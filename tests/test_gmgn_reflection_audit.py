from research.gmgn.twin.reflection_audit import (
    ReflectionCandidate,
    audit_record,
    audit_records,
    summary,
)


def _record(
    *,
    method="GET",
    path="/search",
    query=None,
    request_body=None,
    request_headers=None,
    response_headers=None,
    response_body=None,
    source_id="har#0",
):
    return {
        "method": method,
        "origin": "https://gmgn.ai",
        "path": path,
        "query": query or {},
        "request_headers": request_headers or {},
        "request_body": request_body,
        "status": 200,
        "response_headers": response_headers or {},
        "response_body": response_body,
        "time_ms": 12,
        "source_id": source_id,
    }


def test_html_body_reflection_of_query_param_is_flagged_high():
    rec = _record(
        query={"q": "reflectme_string"},
        response_headers={"content-type": "text/html; charset=utf-8"},
        response_body="<html><body><h1>Search results for reflectme_string</h1></body></html>",
    )
    candidates = audit_record(rec)
    assert len(candidates) == 1
    c = candidates[0]
    assert c.reflected_from == "query"
    assert c.reflected_param == "q"
    assert c.reflection_context == "html_body"
    assert c.encoded is False
    assert c.tier in {"high", "critical-review"}


def test_script_body_reflection_scores_critical_review():
    rec = _record(
        query={"callback": "reflectme_string"},
        response_headers={"content-type": "text/html"},
        response_body="<html><body><script>var cb = reflectme_string;</script></body></html>",
    )
    candidates = audit_record(rec)
    assert candidates
    c = candidates[0]
    assert c.reflection_context == "script_body"
    assert c.tier == "critical-review"


def test_html_encoded_reflection_is_downgraded():
    rec = _record(
        query={"q": "canary_value"},
        response_headers={"content-type": "text/html"},
        response_body="<html>results for &lt;canary_value&gt; escaped</html>",
    )
    candidates = audit_record(rec)
    assert candidates
    c = candidates[0]
    assert c.encoded is True
    assert c.tier in {"low", "medium"}


def test_json_string_value_reflection_is_low_priority():
    rec = _record(
        method="POST",
        path="/api/echo",
        request_body={"note": "hello_world_value"},
        response_headers={"content-type": "application/json"},
        response_body={"echoed": "hello_world_value"},
    )
    candidates = audit_record(rec)
    assert candidates
    c = candidates[0]
    assert c.reflection_context in {"json_string", "other"}
    assert c.tier in {"low", "medium"}


def test_reflection_of_redactor_label_is_ignored():
    rec = _record(
        query={"tok": "<JWT_1>"},
        response_headers={"content-type": "text/html"},
        response_body="<html>token: <JWT_1></html>",
    )
    assert audit_record(rec) == []


def test_short_values_are_ignored():
    rec = _record(
        query={"c": "ab"},
        response_headers={"content-type": "text/html"},
        response_body="<html>c=ab</html>",
    )
    assert audit_record(rec) == []


def test_no_reflection_produces_no_candidate():
    rec = _record(
        query={"q": "somesearchterm"},
        response_headers={"content-type": "text/html"},
        response_body="<html>results not present</html>",
    )
    assert audit_record(rec) == []


def test_auth_observed_raises_the_score():
    unauth = audit_record(_record(
        query={"q": "canaryvalue"},
        response_headers={"content-type": "text/html"},
        response_body="<html>canaryvalue</html>",
    ))[0]
    auth = audit_record(_record(
        query={"q": "canaryvalue"},
        request_headers={"authorization": "Bearer <REDACTED>"},
        response_headers={"content-type": "text/html"},
        response_body="<html>canaryvalue</html>",
    ))[0]
    assert auth.auth_observed is True
    assert unauth.auth_observed is False
    assert auth.score >= unauth.score


def test_audit_records_sorts_by_score_desc():
    weak = _record(
        source_id="weak",
        query={"q": "aaaa_weak_reflection"},
        response_headers={"content-type": "application/json"},
        response_body={"echo": "aaaa_weak_reflection"},
    )
    strong = _record(
        source_id="strong",
        query={"q": "bbbb_strong_reflection"},
        response_headers={"content-type": "text/html"},
        response_body="<html><script>x=bbbb_strong_reflection</script></html>",
    )
    ranked = audit_records([weak, strong])
    assert ranked[0].source_id == "strong"
    assert ranked[-1].source_id == "weak"


def test_summary_aggregates_and_names_its_limits():
    rec = _record(
        query={"q": "reflected_canary"},
        response_headers={"content-type": "text/html"},
        response_body="<html>reflected_canary</html>",
    )
    result = summary(audit_records([rec]))
    assert result["total_candidates"] == 1
    assert result["by_tier"]["high"] + result["by_tier"]["critical-review"] >= 1
    assert "mock-first" in result["note"]
    assert "never claims a live" in result["note"]


def test_reflection_candidate_to_dict_round_trips_fields():
    rec = _record(
        query={"q": "reflected_canary_value"},
        response_headers={"content-type": "text/html"},
        response_body="<html>reflected_canary_value</html>",
    )
    c = audit_record(rec)[0]
    d = c.to_dict()
    assert d["method"] == c.method
    assert d["path"] == c.path
    assert d["reflected_from"] == c.reflected_from
    assert d["reflected_param"] == c.reflected_param
    assert d["reflection_context"] == c.reflection_context
    assert d["tier"] == c.tier
    assert d["score"] == c.score
