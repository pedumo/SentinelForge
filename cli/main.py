"""Hunt CLI.

Subcommands: init, scope add/show/rm, target add/list, recon, dns, http, urls,
tech, ports, scan, triage, findings, status, report, resume, run, verify, migrate.

Safety model: passive stages run freely against in-scope targets. ACTIVE stages
(ports, scan) refuse unless `--allow-active` is given AND the program record has
active_testing_authorized=1.
"""
from __future__ import annotations

import argparse
import os
import sys

from config.settings import write_default_config, load_config, DEFAULT_CONFIG
from core.app import build_app
from core.stages import build_stages, default_run_order, PASSIVE_STAGES, ACTIVE_STAGES
from database.schema import apply_schema, current_version

DEFAULT_CONFIG_PATH = "~/.hunt/config.yaml"


def _common(p: argparse.ArgumentParser):
    p.add_argument("--config", default=DEFAULT_CONFIG_PATH)
    p.add_argument("--dry-run", action="store_true",
                   help="print what would run without executing tools")


def cmd_init(args):
    from database.connection import connect
    path = args.config
    write_default_config(path)
    cfg = load_config(path)
    conn = connect(cfg.db_path)
    v = apply_schema(conn)
    conn.close()
    print(f"[+] Config written: {path}")
    print(f"[+] Database initialized: {cfg.db_path} (schema v{v})")
    print("[+] Run: hunt scope add --help and hunt target add --help")


def cmd_scope_add(args):
    ctx = build_app(args.config, program_name=args.program)
    from scope.engine import normalize_host
    pattern = args.pattern
    if args.type in ("domain", "subdomain", "wildcard"):
        pattern = normalize_host(pattern)
    ctx.repo.add_scope_rule(ctx.program_id, args.type, pattern,
                            excluded=args.exclude, note=args.note)
    print(f"[+] scope rule added: {args.type} {'EXCLUDE ' if args.exclude else ''}{pattern}")
    ctx.logger.close(); ctx.conn.close()


def cmd_scope_show(args):
    ctx = build_app(args.config, program_name=args.program)
    rules = ctx.repo.list_scope_rules(ctx.program_id)
    if not rules:
        print("[!] no scope rules")
    for r in rules:
        tag = "EXCLUDE" if r["excluded"] else "INCLUDE"
        print(f"  #{r['id']} [{tag}] {r['rule_type']:<9} {r['pattern']}")
    ctx.logger.close(); ctx.conn.close()


def cmd_scope_rm(args):
    ctx = build_app(args.config, program_name=args.program)
    ctx.repo.delete_scope_rule(args.rule_id)
    print(f"[+] removed rule #{args.rule_id}")
    ctx.logger.close(); ctx.conn.close()


def cmd_target_add(args):
    ctx = build_app(args.config)
    pid = ctx.repo.get_or_create_program(args.program, root_domain=args.root,
                                         description=args.description)
    ctx.repo.set_active_authorization(pid, args.authorize)
    if args.root:
        from scope.engine import normalize_host
        root = normalize_host(args.root)
        ctx.repo.upsert_asset(pid, root, "domain", "manual")
        # seed a sensible include rule for the root domain
        ctx.repo.add_scope_rule(pid, "domain", root, excluded=False,
                                note="root domain seed")
        print(f"[+] target added: program={args.program!r} root={root!r}")
    print(f"[+] active_testing_authorized = {1 if args.authorize else 0}")
    print("[!] RECOMMENDED: explicitly add/remove scope rules with 'hunt scope add'")
    ctx.logger.close(); ctx.conn.close()


def cmd_target_list(args):
    ctx = build_app(args.config)
    for p in ctx.repo.list_programs():
        auth = "AUTHORIZED" if p["active_testing_authorized"] else "not-authorized"
        print(f"  #{p['id']} {p['name']:<30} root={p['root_domain']} [{auth}]")
    ctx.logger.close(); ctx.conn.close()


def _run_stages(args, names):
    ctx = build_app(args.config, program_name=args.program,
                    allow_active=args.allow_active, dry_run=args.dry_run)
    pipeline = build_stages(ctx)
    results = pipeline.run(ctx, names)
    print()
    for name, res in results.items():
        print(f"  stage {name:<9} -> {res}")
    ctx.logger.close(); ctx.conn.close()
    # non-zero exit if any active stage was requested without authorization
    if args.allow_active is False and (set(names) & set(ACTIVE_STAGES)):
        return 2
    return 0


def _ensure_ready_for_run(args, ctx=None):
    from deps.manager import ensure_dependencies, render_report, detect_environment
    if ctx is None:
        ctx = build_app(args.config, program_name=getattr(args, "program", None),
                        allow_active=getattr(args, "allow_active", False),
                        dry_run=getattr(args, "dry_run", False))
    ready, checks, installs, tools = ensure_dependencies(
        ctx.config, ctx.logger, install=getattr(args, "install_deps", False),
        include_optional=getattr(args, "install_optional", False))
    if installs:
        print("[*] dependency installation results:")
        for name, r in installs.items():
            print(f"    {name:<14} {r['status']}" + (f" -- {r.get('reason') or r.get('detail','')}" if r.get('reason') or r.get('detail') else ""))
    if not ready:
        print("[!] Hunt is NOT READY. Missing/failed REQUIRED dependencies:")
        for c in checks:
            if c.tier == "REQUIRED" and not c.verified:
                print(f"    {c.name}: {c.note or 'not verified'}")
        print("    Run: hunt deps install --all  (or install the missing toolchain manually)")
        return False, ctx
    return True, ctx


def cmd_run(args):
    ready, ctx = _ensure_ready_for_run(args)
    if not ready:
        ctx.logger.close(); ctx.conn.close()
        return 2
    pipeline = build_stages(ctx)
    names = default_run_order(args.allow_active)
    results = pipeline.run(ctx, names)
    for name, res in results.items():
        print(f"  stage {name:<9} -> {res}")
    ctx.logger.close(); ctx.conn.close()
    return 0


def cmd_stage(args, name):
    return _run_stages(args, [name])


def cmd_status(args):
    ctx = build_app(args.config, program_name=args.program)
    counts = ctx.repo.count_findings_by_status(ctx.program_id)
    print(f"[*] Program: {ctx.program_name}")
    print("[*] Checkpoints:")
    for s in default_run_order(args.allow_active):
        cp = ctx.repo.get_checkpoint(ctx.program_id, s)
        state = "done" if cp and cp.get("status") == "done" else "pending"
        print(f"    {s:<9} {state}")
    print("[*] Finding statuses:")
    for k in ("new", "duplicate", "confirmed", "false_positive", "needs_review",
              "accepted_risk", "reported", "resolved"):
        if counts.get(k):
            print(f"    {k:<16} {counts[k]}")
    print("[*] Tools:")
    for name, t in ctx.tools.items():
        mark = "yes" if t.found else "no"
        print(f"    {name:<12} found={mark}")
    ctx.logger.close(); ctx.conn.close()
    return 0


def cmd_findings(args):
    ctx = build_app(args.config, program_name=args.program)
    rows = ctx.repo.list_findings(ctx.program_id, severity=args.severity,
                                  status=args.status, limit=args.limit)
    for f in rows:
        sev = f["severity"] or "unknown"
        name = f["template_name"] or f["template_id"] or f["finding_type"] or "?"
        loc = f["matched_url"] or f["host"] or ""
        print(f"  #{f['id']} [{sev:<6}] [{f['status']:<14}] {name} :: {loc}")
    print(f"  ({len(rows)} findings)")
    ctx.logger.close(); ctx.conn.close()
    return 0


def cmd_triage(args):
    ctx = build_app(args.config, program_name=args.program)
    from triage.engine import mark, STATUSES
    if args.list_statuses:
        print("statuses:", ", ".join(sorted(STATUSES)))
        return 0
    if not args.set_status:
        print("[!] use --set-status STATUS (or --list-statuses)")
        return 1
    changed = 0
    for fid in args.finding_id:
        try:
            mark(ctx, int(fid), args.set_status)
            changed += 1
        except ValueError as e:
            print(f"[!] finding {fid}: {e}")
    print(f"[+] triaged {changed} finding(s) -> {args.set_status}")
    ctx.logger.close(); ctx.conn.close()
    return 0


def cmd_report(args):
    ctx = build_app(args.config, program_name=args.program)
    if args.finding_id:
        from reporting.report import build_finding_report
        md = build_finding_report(ctx, args.finding_id)
        outdir = args.outdir or os.path.join(ctx.config.output_dir, "reports")
        os.makedirs(outdir, exist_ok=True)
        path = os.path.join(outdir, f"finding_{args.finding_id}_report.md")
        with open(path, "w") as f:
            f.write(md)
        print(f"[+] per-finding report: {path}")
        ctx.logger.close(); ctx.conn.close()
        return 0
    from reporting.report import generate_report
    paths = generate_report(ctx, args.outdir)
    print(f"[+] markdown: {paths['markdown']}")
    print(f"[+] html:     {paths['html']}")
    # reporting bundle (summary.html, findings.json/csv, verified/, manual-review/, ...)
    base = args.outdir or os.path.join(ctx.config.output_dir, "reports", "bundle")
    from reporting.bundle import generate_bundle, report_integrity_check
    bundle = generate_bundle(ctx, base)
    print(f"[+] bundle summary: {bundle['summary']}")
    print(f"[+] bundle json:    {bundle['json']}")
    print(f"[+] bundle csv:     {bundle['csv']}")
    print(f"[+] bundle exec:    {bundle['execution']}")
    print(f"[+] bundle failures:{bundle['failures']}")
    print(f"[+] bundle manual:  {bundle['manual_review']}")
    # report integrity (spec §23)
    import json as _json
    integrity = _json.load(open(bundle['integrity']))
    print(f"[+] report integrity: {integrity['integrity_status']} "
          f"(claimed={integrity['verified_claimed']} actual={integrity['verified_actual']})")
    if integrity["integrity_status"] == "REPORT_INTEGRITY_FAILURE":
        print("[!] REPORT_INTEGRITY_FAILURE: report claims do not match database.")
        ctx.logger.close(); ctx.conn.close()
        return 3
    ctx.logger.close(); ctx.conn.close()
    return 0


def cmd_resume(args):
    ctx = build_app(args.config, program_name=args.program,
                    allow_active=args.allow_active, dry_run=args.dry_run)
    pipeline = build_stages(ctx)
    order = default_run_order(args.allow_active)
    # only re-run stages that are not already done
    todo = [s for s in order if not (ctx.repo.get_checkpoint(ctx.program_id, s)
                                     and ctx.repo.get_checkpoint(ctx.program_id, s).get("status") == "done")]
    print(f"[*] resuming pending stages: {todo}")
    results = pipeline.run(ctx, todo)
    for n, r in results.items():
        print(f"  stage {n:<9} -> {r}")
    ctx.logger.close(); ctx.conn.close()
    return 0


def cmd_verify(args):
    ctx = build_app(args.config)
    print("[*] Tool discovery report")
    print(f"    {'tool':<12} {'found':<6} version")
    for name, t in sorted(ctx.tools.items()):
        ver = t.version or "(unknown)"
        probe = "" if t.version_probe_ok else "  [probe failed]"
        print(f"    {name:<12} {'yes' if t.found else 'no ':<6} {ver}{probe}")
    missing = [n for n, t in ctx.tools.items() if not t.found]
    print()
    if missing:
        print(f"[!] {len(missing)} tool(s) not found: {', '.join(missing)}")
        print("    Their stages are disabled. Run 'hunt verify' again after install.")
    else:
        print("[+] all configured tools found")
    print("[!] NOTE: command-line flag correctness is UNVERIFIED until each stage is")
    print("    exercised. Use 'hunt <stage> --dry-run' to inspect argv safely.")
    ctx.logger.close(); ctx.conn.close()
    return 0


def cmd_migrate(args):
    from migration.migrate import migrate_legacy
    cfg = load_config(args.config)
    result = migrate_legacy(args.legacy_db, cfg.db_path,
                            map_to_program=args.map_program)
    print(f"[+] imported {result['imported']} findings, skipped {result['skipped']}")
    print(f"[+] backup of legacy DB: {result['backup']}")
    print(f"[+] targets mapped to programs: {result['targets']}")
    return 0


def cmd_deps(args):
    """Dependency check/install with mandatory post-install verification."""
    import json as _json
    from deps.manager import (check_dependencies, detect_environment, render_report,
                              preflight, ensure_dependencies, install_missing_tools)
    ctx = build_app(args.config)
    env = detect_environment()
    if args.action == "check":
        out = preflight(load_config(args.config), ctx.tools, ctx.logger)
        if getattr(args, "json", False):
            print(_json.dumps(out, indent=2))
        else:
            print(render_report(env, check_dependencies(ctx.tools, ctx.config.tools_enabled)))
        ctx.logger.close(); ctx.conn.close()
        return 0 if out["preflight_status"] == "OK" else 1
    if args.action == "install":
        req_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "requirements.txt")
        from deps.manager import install_python_deps
        py_ok, py_msg = install_python_deps(req_path, ctx.logger)
        print(f"[+] python deps: {'OK' if py_ok else 'FAILED'}")
        ready, checks, results, tools = ensure_dependencies(
            ctx.config, ctx.logger, install=True, include_optional=getattr(args, "all", False))
        for name, r in results.items():
            print(f"    {name:<14} {r['status']}")
        print(render_report(detect_environment(), checks))
        ctx.logger.close(); ctx.conn.close()
        return 0 if py_ok and ready else 2
    return 1


def cmd_doctor(args):
    import json
    from deps.manager import ensure_dependencies, detect_environment, render_report
    ctx = build_app(args.config)
    ready, checks, results, tools = ensure_dependencies(
        ctx.config, ctx.logger, install=args.fix, include_optional=args.all)
    print(render_report(detect_environment(), checks))
    print("\nRESULT: " + ("PRODUCTION READY" if ready else "NOT READY"))
    if results:
        print("INSTALL RESULTS:")
        for n, r in results.items(): print(f"  {n}: {r['status']}")
    if args.json:
        print(json.dumps({"ready": ready, "checks": [c.__dict__ for c in checks], "install": results}, indent=2))
    ctx.logger.close(); ctx.conn.close()
    return 0 if ready else 1


def cmd_self_test(args):
    import importlib
    from deps.manager import ensure_dependencies
    ctx = build_app(args.config)
    failures=[]
    for mod in ("core.app", "scope.engine", "database.repository", "recon.stages", "dns.stages",
                "httpintel.stages", "crawling.stages", "scanning.nuclei", "verification.engine"):
        try: importlib.import_module(mod)
        except Exception as e: failures.append(f"import {mod}: {e}")
    ready, checks, _, _ = ensure_dependencies(ctx.config, ctx.logger, install=False)
    mandatory=[c for c in checks if c.tier=="REQUIRED" and not c.verified]
    print("CORE: " + ("PASS" if not failures else "FAIL"))
    print("DEPENDENCIES: " + ("PASS" if not mandatory else "FAIL"))
    for f in failures: print("  "+f)
    if mandatory:
        for c in mandatory: print(f"  {c.name}: {c.note or 'not verified'}")
    ctx.logger.close(); ctx.conn.close()
    return 0 if not failures and ready else 1


def cmd_batch(args):
    """Batch target mode with run-id isolation, bounded workers, idempotency."""
    import shlex
    from core.factory import build_target_context
    from core.runs import BatchRunner, new_run_key
    from scope.loader import load_scope_file
    from config.settings import load_config as _load_cfg
    from core.app import build_app

    cfg = _load_cfg(args.config)
    scope_cfg = load_scope_file(args.scope)
    if args.install_deps:
        from deps.manager import ensure_dependencies
        from tools.discovery import discover_tools
        tools = discover_tools(enabled=cfg.tools_enabled, path_prefix=cfg.tool_path_prefix)
        ready, checks, results, _ = ensure_dependencies(cfg, None, install=True, include_optional=False)
        if not ready:
            print("[!] REQUIRED dependencies are not ready; aborting batch.")
            for c in checks:
                if c.tier == "REQUIRED" and not c.verified: print(f"    {c.name}: {c.note}")
            return 2

    if scope_cfg.rejections:
        print("[!] Scope entries rejected (malformed):")
        for r in scope_cfg.rejections:
            print(f"    {r['value']!r}: {r['reason']}")
    if not scope_cfg.rules:
        print("[!] No valid scope rules; aborting.")
        return 1
    print(f"[*] authorized={scope_cfg.authorized}  allowed_ports={scope_cfg.allowed_ports}")

    # load targets from file or args
    targets = list(args.targets) if args.targets else []
    if args.targets_file:
        with open(args.targets_file) as f:
            targets += [l.strip() for l in f if l.strip() and not l.lstrip().startswith("#")]
    if not targets:
        print("[!] no targets provided (use --targets or --targets-file)")
        return 1
    # de-dup
    seen = set(); uniq = []
    for t in targets:
        if t not in seen:
            seen.add(t); uniq.append(t)
    targets = uniq

    # establish a "master" program to hold the run record (create if missing)
    from database.connection import connect
    from database.schema import apply_schema
    from database.repository import Repository
    _master_name = scope_cfg.program_name or "batch"
    _conn = connect(cfg.db_path); apply_schema(_conn)
    _repo = Repository(_conn)
    program_id = _repo.get_or_create_program(_master_name, root_domain=_master_name,
                                             description="batch master")
    run_key = new_run_key()
    runner = BatchRunner(_repo, run_key=run_key, mode="batch")

    base_dir = os.path.join(cfg.output_dir, "runs")
    os.makedirs(base_dir, exist_ok=True)

    def factory(target):
        return build_target_context(cfg, scope_cfg, target,
                                    allow_active=args.allow_active,
                                    dry_run=args.dry_run)

    if args.recheck:
        pass  # handled per stage
    res = runner.process(
        scope_cfg, targets, program_id, factory,
        workers=args.workers, allow_active=args.allow_active,
        dry_run=args.dry_run, base_dir=base_dir, recheck=args.recheck,
        logger=None,
    )
    print(f"[+] run_key: {res['run_key']}")
    print(f"[+] run_dir: {res['run_dir']}")
    print(f"[+] accepted in scope: {res['accepted']}  rejected/blocked: {res['rejected']}")
    for t, r in res["results"].items():
        print(f"    {t:<30} {r}")
    print(f"[+] manifest counts: {res['manifest_counts']}")
    _conn.close()
    return 0


def cmd_verify_findings(args):
    """Run the verification engine over findings (safe, conservative)."""
    from core.app import build_app
    from verification.engine import verify_finding
    ctx = build_app(args.config, program_name=args.program)
    rows = ctx.repo.list_findings(ctx.program_id)
    counts = {}
    for f in rows:
        vr = verify_finding(ctx, f)
        counts[vr.outcome] = counts.get(vr.outcome, 0) + 1
        print(f"  #{f['id']} [{f['severity']}] -> {vr.outcome}  (confidence {vr.confidence:.2f}) "
              f"{' '.join(vr.reasons)}")
    print(f"[+] verification summary: {counts}")
    ctx.logger.close(); ctx.conn.close()
    return 0


def cmd_triage_ai(args):
    """Run the AI/heuristic triage layer over findings."""
    from core.app import build_app
    from ai.triage import triage_finding
    ctx = build_app(args.config, program_name=args.program)
    rows = ctx.repo.list_findings(ctx.program_id)
    for f in rows:
        res = triage_finding(ctx, f, use_llm=args.use_llm)
        print(f"  #{f['id']} [{f['severity']}] -> {res.classification} "
              f"(conf {res.confidence:.2f}) {res.reason}")
    ctx.logger.close(); ctx.conn.close()
    return 0


def cmd_target_meta(args):
    """Set operator-supplied program economics (payout tiers, disclosure)."""
    import json as _json
    from core.app import build_app
    from core.events import emit
    from valuation.payout_model import parse_payout_json, payout_tiers_for
    ctx = build_app(args.config, program_name=args.program)
    payout_json = None
    if args.payout:
        payout_json = _json.dumps(payout_tiers_for(args.payout))
    elif args.payout_json:
        parsed = parse_payout_json(args.payout_json)
        if not parsed:
            print(f"[!] payout-json invalid; expected e.g. "
                  f'{{"critical": 5000, "high": 2000, "medium": 500, "low": 100}}',
                  file=sys.stderr)
            ctx.logger.close(); ctx.conn.close()
            return 1
        payout_json = args.payout_json
    elif args.reset_payout:
        payout_json = "{}"
    ctx.repo.upsert_program_meta(
        ctx.program_id, payout_json=payout_json, disclosure=args.disclosure,
        program_notes=args.note,
    )
    emit(ctx, "payout_updated", actor="operator", ref_type="program",
         ref_id=ctx.program_id,
         data={"program": ctx.program_name, "payout_json": payout_json,
               "disclosure": args.disclosure, "note": args.note})
    print(f"[+] program meta updated: {ctx.program_name}")
    if payout_json:
        tiers = parse_payout_json(payout_json) or payout_tiers_for("standard")
        print(f"[+] payout map: {tiers}")
    ctx.logger.close(); ctx.conn.close()
    return 0


def cmd_portfolio(args):
    """Rank all programs by expected value per research hour."""
    from core.app import build_app
    from core.events import emit
    from valuation.portfolio import rank_programs
    ctx = build_app(args.config)
    scores = rank_programs(
        ctx.repo, ctx.config.valuation, persist=True,
        emit_event=lambda **kw: emit(ctx, **kw),
        min_ev_per_hour=args.min_ev,
    )
    if not scores:
        print("[!] no programs registered. Add one with: hunt target add")
        ctx.logger.close(); ctx.conn.close()
        return 0
    print(f"{'#':<4}{'program':<30}{'EV/hr':>9} {'find':>6} {'accept':>7} "
          f"{'payout':>8} {'conf':>6}")
    for s in scores:
        print(f"#{s.program_id:<3}{s.program_name:<30}{s.ev_per_hour:>9.4f} "
              f"{s.finding_rate:>6.3f} {s.acceptance_rate:>7.2f} "
              f"${s.expected_payout:>7.0f} {s.confidence:>6.2f}")
    if args.explain:
        print()
        for s in scores[: (args.explain if isinstance(args.explain, int) else len(scores))]:
            print(f"-- {s.program_name} (EV ${s.ev_per_hour:.4f}/h, conf {s.confidence:.2f})")
            for line in s.explanation:
                print(f"   {line}")
    ctx.logger.close(); ctx.conn.close()
    return 0


def cmd_events(args):
    """Inspect the append-only audit event log."""
    from core.app import build_app
    ctx = build_app(args.config)
    rows = ctx.repo.list_events(
        kind=args.kind, program_id=ctx.program_id if args.program else None,
        limit=args.limit,
    )
    if not rows:
        print("[!] no events recorded")
    for e in rows:
        ref = f" {e['ref_type']}#{e['ref_id']}" if e["ref_type"] else ""
        print(f"  #{e['seq']:<6} {e['occurred_at']} {e['actor']:<10} "
              f"{e['kind']:<24}{ref} (program {e['program_id']})")
    ctx.logger.close(); ctx.conn.close()
    return 0


def cmd_hunt(args):
    """One-command end-to-end workflow: passive intel -> candidates -> active
    verification -> triage -> report. Resumable via checkpoints + per-item
    hunt_state."""
    from core.app import build_app
    from core.stages import build_stages, default_run_order

    ctx = build_app(args.config, program_name=args.program,
                    allow_active=args.allow_active, dry_run=args.dry_run)
    names = default_run_order(args.allow_active)
    pipeline = build_stages(ctx)
    results = pipeline.run(ctx, names)
    for name, res in results.items():
        print(f"  stage {name:<9} -> {res}")

    print()
    counts = ctx.repo.count_candidates_by_status(ctx.program_id)
    print(f"[+] candidates: {counts or 'none'}")
    print("[+] findings:")
    fcounts = ctx.repo.count_findings_by_status(ctx.program_id)
    for k in ("new", "needs_review", "confirmed", "false_positive", "reported"):
        if fcounts.get(k):
            print(f"    {k:<16} {fcounts[k]}")
    for f in ctx.repo.list_findings(ctx.program_id, limit=25):
        sev = f["severity"] or "unknown"
        print(f"    #{f['id']} [{sev:<6}] [{f['status']:<18}] "
              f"{f['template_name'] or f['finding_type'] or '?'} :: "
              f"{f['matched_url'] or f['host'] or ''}")
    ctx.logger.close(); ctx.conn.close()
    return 0 if not (args.allow_active is False and (set(names) & set(ACTIVE_STAGES))) else 2


def cmd_candidates(args):
    from core.app import build_app
    ctx = build_app(args.config, program_name=args.program)
    rows = ctx.repo.list_candidates(ctx.program_id, vuln_class=args.class_,
                                    status=args.status, limit=args.limit,
                                    min_priority=args.min_priority)
    for c in rows:
        print(f"  #{c['id']} [{c['status']:<10}] [{c['vuln_class']:<12}] "
              f"prio={c['priority']:.2f} {c['target']} "
              f"p={c['parameter'] or '-'} :: {(c['reason'] or '')[:60]}")
    print(f"  ({len(rows)} candidates)")
    ctx.logger.close(); ctx.conn.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hunt", description="Scope-safe bug-bounty recon framework")
    p.add_argument("--version", action="version", version="hunt 2.0.0")
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("init", help="write config and initialize database")
    _common(sp); sp.set_defaults(func=cmd_init)

    sp = sub.add_parser("target", help="manage programs/targets")
    tsp = sp.add_subparsers(dest="target_cmd", required=True)
    ta = tsp.add_parser("add", help="add a program/target")
    _common(ta); ta.add_argument("--program", required=True)
    ta.add_argument("--root", help="root domain")
    ta.add_argument("--description")
    ta.add_argument("--authorize", action="store_true",
                    help="set active_testing_authorized=1 (required for active stages)")
    ta.set_defaults(func=cmd_target_add)
    tl = tsp.add_parser("list", help="list programs")
    _common(tl); tl.set_defaults(func=cmd_target_list)
    tm = tsp.add_parser("meta", help="set program economics (payout tiers, disclosure)")
    _common(tm); tm.add_argument("--program", required=True)
    tm.add_argument("--payout", choices=["premium", "standard", "community"],
                    help="coarse payout tier preset")
    tm.add_argument("--payout-json",
                    help='exact tier map, e.g. {"critical": 5000, "high": 2000}')
    tm.add_argument("--reset-payout", action="store_true",
                    help="clear the custom payout map")
    tm.add_argument("--disclosure", choices=["public", "private", "unknown"])
    tm.add_argument("--note")
    tm.set_defaults(func=cmd_target_meta)

    sp = sub.add_parser("scope", help="manage scope rules")
    sc = sp.add_subparsers(dest="scope_cmd", required=True)
    sa = sc.add_parser("add", help="add a scope rule")
    _common(sa); sa.add_argument("--program", required=True)
    sa.add_argument("--type", required=True,
                    choices=["domain", "subdomain", "wildcard", "ip", "cidr",
                             "iprange", "url"])
    sa.add_argument("pattern")
    sa.add_argument("--exclude", action="store_true")
    sa.add_argument("--note")
    sa.set_defaults(func=cmd_scope_add)
    ss = sc.add_parser("show", help="show scope rules")
    _common(ss); ss.add_argument("--program", required=True)
    ss.set_defaults(func=cmd_scope_show)
    sr = sc.add_parser("rm", help="remove a scope rule")
    _common(sr); sr.add_argument("--program", required=True)
    sr.add_argument("--rule-id", type=int, required=True)
    sr.set_defaults(func=cmd_scope_rm)

    def stage_sub(name, help):
        s = sub.add_parser(name, help=help)
        _common(s); s.add_argument("--program", required=True)
        s.add_argument("--allow-active", action="store_true",
                       help="permit active testing (must be program-authorized)")
        s.set_defaults(func=lambda a, n=name: cmd_stage(a, n))

    stage_sub("recon", "passive subdomain discovery")
    stage_sub("dns", "dnsx resolution")
    stage_sub("http", "httpx fingerprinting")
    stage_sub("urls", "URL discovery (gau/waybackurls/katana)")
    stage_sub("wellknown", "probe well-known files (robots, security.txt, git, env)")
    stage_sub("js", "JS endpoint/secret intelligence")
    stage_sub("api", "API discovery (OpenAPI/GraphQL)")
    stage_sub("tech", "technology intelligence")
    stage_sub("ports", "ACTIVE port scan (naabu/nmap)")
    stage_sub("scan", "ACTIVE nuclei scan")
    stage_sub("classify", "classify endpoints")
    stage_sub("params", "parameter intelligence")

    cs = sub.add_parser("candidates", help="generate + rank vulnerability "
                                           "candidates (add --list to inspect)")
    _common(cs); cs.add_argument("--program", required=True)
    cs.add_argument("--allow-active", action="store_true")
    cs.add_argument("--list", action="store_true",
                    help="list candidates instead of generating them")
    cs.add_argument("--class", dest="class_", help="vuln class filter (sqli, xss, ...)")
    cs.add_argument("--status", help="status filter (open, verified, ...)")
    cs.add_argument("--min-priority", type=float)
    cs.add_argument("--limit", type=int)
    cs.set_defaults(func=lambda a: cmd_candidates(a) if a.list
                    else cmd_stage(a, "candidates"))
    stage_sub("verify", "ACTIVE vulnerability verification engines")

    h = sub.add_parser("hunt", help="one-command end-to-end hunt (resumable)")
    _common(h); h.add_argument("--program", required=True)
    h.add_argument("--allow-active", action="store_true")
    h.add_argument("--install-deps", action="store_true")
    h.add_argument("--install-optional", action="store_true")
    h.set_defaults(func=cmd_hunt)

    r = sub.add_parser("run", help="run full pipeline")
    _common(r); r.add_argument("--program", required=True)
    r.add_argument("--allow-active", action="store_true")
    r.add_argument("--install-deps", action="store_true", help="install missing REQUIRED tools before running")
    r.add_argument("--install-optional", action="store_true", help="also install optional enhancement tools")
    r.set_defaults(func=cmd_run)

    st = sub.add_parser("status", help="show pipeline + finding status")
    _common(st); st.add_argument("--program", required=True)
    st.add_argument("--allow-active", action="store_true")
    st.set_defaults(func=cmd_status)

    fi = sub.add_parser("findings", help="list findings")
    _common(fi); fi.add_argument("--program", required=True)
    fi.add_argument("--severity")
    fi.add_argument("--status")
    fi.add_argument("--limit", type=int)
    fi.set_defaults(func=cmd_findings)

    tr = sub.add_parser("triage", help="triage findings")
    _common(tr); tr.add_argument("--program", required=True)
    tr.add_argument("finding_id", nargs="*")
    tr.add_argument("--set-status")
    tr.add_argument("--list-statuses", action="store_true")
    tr.set_defaults(func=cmd_triage)

    rp = sub.add_parser("report", help="generate reports")
    _common(rp); rp.add_argument("--program", required=True)
    rp.add_argument("--outdir")
    rp.add_argument("--finding-id", type=int,
                    help="generate a submission-ready per-finding report")
    rp.set_defaults(func=cmd_report)

    rs = sub.add_parser("resume", help="resume incomplete stages")
    _common(rs); rs.add_argument("--program", required=True)
    rs.add_argument("--allow-active", action="store_true")
    rs.set_defaults(func=cmd_resume)

    vf = sub.add_parser("tools", help="report installed tools")
    _common(vf); vf.set_defaults(func=cmd_verify)

    mg = sub.add_parser("migrate", help="migrate legacy hunt_history.db")
    _common(mg); mg.add_argument("--legacy-db", required=True)
    mg.add_argument("--map-program", help="map all legacy targets to one program")
    mg.set_defaults(func=cmd_migrate)

    dp = sub.add_parser("doctor", help="verify runtime and external tool readiness")
    _common(dp); dp.add_argument("--fix", action="store_true", help="install missing REQUIRED dependencies")
    dp.add_argument("--all", action="store_true", help="also install optional tools when fixing")
    dp.add_argument("--json", action="store_true")
    dp.set_defaults(func=cmd_doctor)

    stt = sub.add_parser("self-test", help="run framework integrity and readiness checks")
    _common(stt); stt.set_defaults(func=cmd_self_test)

    dp = sub.add_parser("deps", help="dependency check / install")
    dsub = dp.add_subparsers(dest="action", required=True)
    dc = dsub.add_parser("check", help="detect environment + verify dependencies")
    _common(dc); dc.add_argument("--json", action="store_true",
                                 help="machine-readable preflight output")
    dc.set_defaults(func=cmd_deps)
    di = dsub.add_parser("install", help="install runtime + REQUIRED external tools")
    _common(di); di.add_argument("--all", action="store_true", help="also install optional tools")
    di.set_defaults(func=cmd_deps)

    bt = sub.add_parser("batch", help="batch target mode (targets.txt, workers, runs)")
    bt.add_argument("--config", default=DEFAULT_CONFIG_PATH)
    bt.add_argument("--scope", required=True, help="scope.yaml")
    bt.add_argument("--targets", nargs="*", help="inline targets")
    bt.add_argument("--targets-file", help="targets.txt")
    bt.add_argument("--workers", type=int, default=1)
    bt.add_argument("--allow-active", action="store_true")
    bt.add_argument("--dry-run", action="store_true")
    bt.add_argument("--recheck", action="store_true", help="ignore stage checkpoints")
    bt.add_argument("--install-deps", action="store_true", help="install missing REQUIRED tools before batch")
    bt.set_defaults(func=cmd_batch)

    vf = sub.add_parser("verify-findings", help="run verification engine over findings")
    _common(vf); vf.add_argument("--program", required=True)
    vf.set_defaults(func=cmd_verify_findings)

    ta = sub.add_parser("triage-ai", help="AI/heuristic triage over findings")
    _common(ta); ta.add_argument("--program", required=True)
    ta.add_argument("--use-llm", action="store_true",
                    help="attempt LLM backend if configured")
    ta.set_defaults(func=cmd_triage_ai)

    pf = sub.add_parser("portfolio", help="rank programs by expected value per hour")
    _common(pf); pf.add_argument("--explain", nargs="?", const=True, type=int, default=False,
                                 help="show the EV math (optionally for top N programs)")
    pf.add_argument("--min-ev", type=float,
                    help="only show programs above this EV/hour floor")
    pf.set_defaults(func=cmd_portfolio)

    ev = sub.add_parser("events", help="inspect the append-only audit log")
    _common(ev); ev.add_argument("--program")
    ev.add_argument("--kind", help="filter by event kind (stage_start, payout_updated, ...)")
    ev.add_argument("--limit", type=int, default=100)
    ev.set_defaults(func=cmd_events)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except ValueError as e:
        print(f"[!] {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[!] interrupted", file=sys.stderr)
        return 130
    except Exception as e:  # noqa: BLE001
        print(f"[!] CRITICAL ERROR: {e}", file=sys.stderr)
        return 1
