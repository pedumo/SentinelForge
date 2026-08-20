"""Triage state machine + endpoint classifier tests."""
import pytest

from triage.engine import validate_status, can_transition, STATUSES
from classification.classifier import (classify_endpoint, extract_params,
                                       interesting_param_names)


def test_statuses_valid():
    assert validate_status("new")
    assert validate_status("resolved")
    assert not validate_status("verified")  # scanner match is never auto-verified
    assert not validate_status("nonsense")


def test_new_cannot_skip_to_resolved_without_review():
    assert can_transition("new", "duplicate")
    assert can_transition("new", "confirmed")
    assert can_transition("new", "false_positive")
    assert can_transition("new", "needs_review")
    # 'new' cannot go directly to 'resolved' or 'reported'... reported IS allowed
    assert can_transition("new", "reported")
    assert not can_transition("new", "resolved")


def test_confirm_path():
    assert can_transition("needs_review", "confirmed")
    assert can_transition("confirmed", "reported")
    assert can_transition("reported", "resolved")


def test_false_positive_reopen():
    assert can_transition("false_positive", "needs_review")
    assert can_transition("false_positive", "confirmed")


def test_classifier_admin_and_api():
    classes = classify_endpoint("https://x.com/api/v1/users/1")
    assert "api" in classes
    classes = classify_endpoint("https://x.com/admin/login")
    assert "admin" in classes and "authentication" in classes


def test_classifier_graphql_and_upload():
    assert "graphql" in classify_endpoint("https://x.com/graphql")
    assert "upload" in classify_endpoint("https://x.com/api/upload")


def test_classifier_parameterized():
    assert "parameterized" in classify_endpoint("https://x.com/a?q=1")


def test_interesting_params():
    s = interesting_param_names(["id", "token", "page", "limit"])
    assert {"id", "token"} == s
    assert "page" not in s
    assert "limit" not in s
