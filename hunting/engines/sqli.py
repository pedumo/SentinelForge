"""SQL injection discovery and verification engine.

Strategies (all evidence-anchored, none report from a single anomaly):

 1. Error-based: database-specific error signatures for MySQL/MariaDB,
    PostgreSQL, MSSQL, Oracle, SQLite.
 2. Boolean differential: `AND 1=1` must be structurally ~identical to the
    baseline while `AND 1=2` must diverge (status/length/similarity).
 3. Time-based: `SLEEP(n)`-family payloads must produce a consistent, repeated
    latency delta (>= min_time_delta_sec over >= time_repeats repetitions)
    against controlled baselines.
 4. UNION-style: only when a boolean/time signal already exists AND
    engines.sqli.union_testing is enabled.

False-positive discipline: an anomaly that does not satisfy one of the above
strategies becomes needs_review or false_positive, never a finding.
"""
from __future__ import annotations

import re
import statistics

from hunting.compare import matches_pattern, structural_similarity
from hunting.engines.base import (BaseEngine, Verdict, VERIFIED, FALSE_POSITIVE,
                                  NEEDS_REVIEW, SKIPPED)

# (family, patterns)
DB_ERROR_SIGNATURES = [
    ("mysql", [
        re.compile(r"(?i)you have an error in your sql syntax"),
        re.compile(r"(?i)mysql_|maria(db)?\s*(?:server|db)"),
        re.compile(r"(?i)sqlsyntaxerror|syntax error.*near '"),
        re.compile(r"(?i)unknown column '.*' in 'field list'"),
        re.compile(r"(?i)warning: mysql"),
    ]),
    ("postgresql", [
        re.compile(r"(?i)postgresql|psycopg|pg_|pg_catalog"),
        re.compile(r"(?i)ERROR:\s+syntax error at or near"),
        re.compile(r"(?i)invalid input syntax for (type )?(integer|numeric)"),
        re.compile(r"(?i)column \".*\" does not exist"),
        re.compile(r"(?i)operator does not exist:.*integer"),
    ]),
    ("mssql", [
        re.compile(r"(?i)unclosed quotation mark"),
        re.compile(r"(?i)sql server|microsoft ole db|odbc sql server"),
        re.compile(r"(?i)incorrect syntax near"),
        re.compile(r"(?i)conversion failed when converting"),
    ]),
    ("oracle", [
        re.compile(r"(?i)ORA-[0-9]{4,5}"),
        re.compile(r"(?i)oracle error"),
    ]),
    ("sqlite", [
        re.compile(r"(?i)sqlite3?\.[A-Za-z]+Error|sqlite_error"),
        re.compile(r"(?i)no such (column|table):"),
        re.compile(r"(?i)near \".*\": syntax error"),
    ]),
]

_ERROR_PAYLOADS = ["'", '"', "1'", "1\"", "1)", "1')", "1' OR '1'='1"]
_BOOLEAN_TRUE = ["1 AND 1=1", "1 AND 1=1 --", "1' AND '1'='1", "1\" AND \"1\"=\"1",
                 "1) AND (1=1"]
_BOOLEAN_FALSE = ["1 AND 1=2", "1 AND 1=2 --", "1' AND '1'='2", "1\" AND \"1\"=\"2",
                  "1) AND (1=2"]
_TIME_PAYLOADS = [
    ("mysql", "SLEEP({n})"),
    ("mysql_comment", "1 AND SLEEP({n}) -- "),
    ("postgresql", "PG_SLEEP({n})"),
    ("postgresql_comment", "1 AND PG_SLEEP({n}) --"),
    ("mssql", "WAITFOR DELAY '0:0:{n}'"),
    ("oracle", "DBMS_PIPE.RECEIVE_MESSAGE('a',{n})"),
    ("sqlite", "RANDOMBLOB({n}00000000)"),
]

_SIM_THRESHOLD = 0.93   # "1=1" responses must be at least this similar to baseline
_DIV_THRESHOLD = 0.90   # "1=2" responses must be at most this similar to baseline
_DIV_GAP = 0.06         # and at least this much less similar than the true condition


class SQLiEngine(BaseEngine):
    name = "sqli"
    severity = "high"

    def run(self, candidate) -> Verdict:
        url = self.target_url(candidate)
        param = candidate["parameter"]
        if not param:
            return Verdict(FALSE_POSITIVE, 0.0, ["no parameter"])

        cfg = self.ctx.config.engines.get("sqli", {})
        repeats = int(cfg.get("time_repeats", 3))
        min_delta = float(cfg.get("min_time_delta_sec", 2.0))
        union = bool(cfg.get("union_testing", False))

        baseline = self._baseline(candidate, url, param)
        if baseline is None or baseline.error or baseline.status_code == 0:
            return Verdict(SKIPPED, 0.0, ["baseline failed"])

        # 1) error-based
        err_hits, err_family = self._error_based(candidate, url, param, baseline)
        if err_hits:
            reasons = [f"error-based {err_family}: {err_hits[0]!r}"]
            verdict = Verdict(VERIFIED, 0.92, reasons, severity="high",
                              title="SQL Injection (error-based)",
                              description=(f"Parameter {param!r} reflected a database error "
                                           f"signature ({err_family}) in the response."),
                              impact="Database errors confirm unsanitized SQL interpolation; "
                                     "may allow data extraction or modification.",
                              remediation="Use parameterized queries / prepared statements for "
                                          "all database access.",
                              references=["https://owasp.org/www-community/attacks/SQL_Injection"])
            verdict.evidence_id = self._evidence(candidate)
            return verdict

        # 2) boolean differential
        bool_result = self._boolean_differential(candidate, url, param, baseline)
        if bool_result["verified"]:
            verdict = Verdict(VERIFIED, 0.85, bool_result["reasons"], severity="high",
                              title="SQL Injection (boolean-based)",
                              description=(f"Parameter {param!r} responds differently to "
                                           f"`AND 1=1` vs `AND 1=2` while matching the baseline "
                                           f"for the true condition."),
                              impact="Blind SQL injection allows conditional data extraction.",
                              remediation="Use parameterized queries / prepared statements.",
                              references=["https://owasp.org/www-community/attacks/Blind_SQL_Injection"])
            verdict.evidence_id = self._evidence(candidate)
            return verdict

        # 3) time-based
        time_result = self._time_based(candidate, url, param, baseline,
                                       repeats, min_delta)
        if time_result["verified"]:
            verdict = Verdict(VERIFIED, 0.88, time_result["reasons"], severity="high",
                              title="SQL Injection (time-based)",
                              description=(f"Parameter {param!r} consistently delays responses "
                                           f"for {time_result['payload']!r} (observed "
                                           f"{time_result['observed']:.1f}s vs baseline "
                                           f"{time_result['base']:.1f}s)."),
                              impact="Blind time-based SQL injection allows data extraction.",
                              remediation="Use parameterized queries / prepared statements.",
                              references=["https://owasp.org/www-community/attacks/Blind_SQL_Injection"])
            verdict.evidence_id = self._evidence(candidate)
            return verdict

        # 4) UNION only with prior evidence
        if union and (bool_result["signal"] or time_result["signal"]):
            reasons = bool_result["reasons"] + time_result["reasons"]
            return Verdict(NEEDS_REVIEW, 0.45, reasons + ["union testing requires "
                                                          "manual column-count confirmation"])

        # Aggregate weak signals -> needs_review (never a finding)
        reasons = []
        if bool_result["signal"]:
            reasons += ["boolean differential anomaly (below confirmation thresholds)"]
        if time_result["signal"]:
            reasons += ["single slow response observed; below statistical confidence"]
        if reasons:
            return Verdict(NEEDS_REVIEW, 0.3, reasons)
        return Verdict(FALSE_POSITIVE, 0.15,
                       ["no error signature, no boolean differential, no timing signal"])

    # ---------- strategies ----------
    def _baseline(self, candidate, url: str, param: str):
        value = candidate.get("payload") or "1"
        resp = self.send("GET", url, params={param: value}, candidate=candidate,
                         payload=value, category="baseline", baseline=True)
        return resp

    def _error_based(self, candidate, url, param, baseline):
        for payload in _ERROR_PAYLOADS:
            resp = self.send("GET", url, params={param: payload}, candidate=candidate,
                             payload=payload, category="error_based")
            if resp.error or resp.status_code == 0:
                continue
            for family, pats in DB_ERROR_SIGNATURES:
                hits = matches_pattern(resp.body, pats)
                if hits:
                    return hits, family
        return [], ""

    def _boolean_differential(self, candidate, url, param, baseline):
        for t_payload, f_payload in zip(_BOOLEAN_TRUE, _BOOLEAN_FALSE):
            t_resp = self.send("GET", url, params={param: t_payload}, candidate=candidate,
                               payload=t_payload, category="boolean_true")
            if t_resp.error or t_resp.status_code == 0:
                continue
            sim_t = structural_similarity(baseline, t_resp)
            f_resp = self.send("GET", url, params={param: f_payload}, candidate=candidate,
                               payload=f_payload, category="boolean_false")
            if f_resp.error or f_resp.status_code == 0:
                continue
            sim_f = structural_similarity(baseline, f_resp)
            diff = structural_similarity(t_resp, f_resp)
            if sim_t >= _SIM_THRESHOLD and sim_f < _DIV_THRESHOLD and \
                    (sim_t - sim_f) >= _DIV_GAP and diff < 0.92:
                return {"verified": True, "signal": True,
                        "reasons": [f"boolean differential: true≈baseline ({sim_t:.2f}), "
                                    f"false diverges ({sim_f:.2f})"]}
            if sim_f < _DIV_THRESHOLD:
                return {"verified": False, "signal": True,
                        "reasons": ["boolean false-condition diverged but true-condition "
                                    "did not match baseline"]}
        return {"verified": False, "signal": False, "reasons": []}

    def _time_based(self, candidate, url, param, baseline, repeats, min_delta):
        base_ms = baseline.elapsed_ms or 0
        base_times = []
        for i in range(repeats):
            b = self.send("GET", url, params={param: "1"}, candidate=candidate,
                          payload="timing_baseline", category="timing_baseline")
            if not b.error:
                base_times.append(b.elapsed_ms or 0)
        if not base_times:
            return {"verified": False, "signal": False, "reasons": []}
        base_mean = statistics.mean(base_times)
        base_sd = statistics.stdev(base_times) if len(base_times) > 1 else 0.0

        for family, payload_t in _TIME_PAYLOADS:
            delay = max(int(min_delta), 1)
            payload = payload_t.format(n=delay)
            times = []
            for i in range(repeats):
                r = self.send("GET", url, params={param: payload}, candidate=candidate,
                              payload=payload, category="time_based")
                if r.error:
                    continue
                times.append(r.elapsed_ms or 0)
            if len(times) < max(2, repeats - 1):
                continue
            t_mean = statistics.mean(times)
            # required: mean delta >= min_delta AND clearly above baseline spread
            if t_mean - base_mean >= min_delta * 1000 and \
                    t_mean > base_mean + 3 * base_sd + 500:
                return {"verified": True, "signal": True, "payload": payload,
                        "observed": t_mean / 1000, "base": base_mean / 1000,
                        "reasons": [f"time-based ({family}): {t_mean:.0f}ms vs baseline "
                                    f"{base_mean:.0f}ms over {len(times)} repeats"]}
            if t_mean - base_mean >= min_delta * 500:
                return {"verified": False, "signal": True,
                        "reasons": [f"timing anomaly ({family}) below confidence: "
                                    f"{t_mean:.0f}ms vs {base_mean:.0f}ms"]}
        return {"verified": False, "signal": False, "reasons": []}