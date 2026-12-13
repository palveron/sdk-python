"""Every decision ``/api/v1/verify`` can send has its own ``Decision`` member.

The list below is read from the gateway's answer paths (palveron/gateway
master ``2a1509a79d9c24b87fa80d87bf5414abaf044826``), not from every literal
in the gateway:

* ``crates/gateway/src/handlers/verify.rs`` ``success_response`` and
  ``build_replay_response`` serialise ``GovernanceResult.decision`` /
  the stored Vorgang's decision; ``decision_to_status`` (ca. line 873) maps
  ``BLOCKED`` → 403, ``PENDING_APPROVAL`` → 202, everything else → 200.
* ``crates/guardrail-engine/src/lib.rs`` (external model): ``PASSED``,
  ``MODIFIED``, ``FLAGGED``, ``PENDING_APPROVAL``, ``BLOCKED``.
* ``crates/gateway/src/nge/verdict.rs`` ``GovernanceOutcome::as_decision`` and
  ``nge/gate.rs`` ``SemanticVerdict::as_decision``: ``PASSED``, ``FLAGGED``,
  ``PENDING_APPROVAL``, ``BLOCKED``.
* ``crates/gateway/src/handlers/verify_pipeline.rs``
  ``apply_pii_credential_baseline`` (the built-in protection): ``REDACTED``
  (a credential was masked), ``ANONYMIZED`` (only personal data was masked);
  ``GovernanceResult.decision`` doc comment ca. line 216.
* ``verify_pipeline.rs`` ``client_cache_replay``: only ``BLOCKED`` / ``FLAGGED``.

Not sent by ``/api/v1/verify``: ``ALLOWED`` and ``POLICY_CHANGE`` (trace and
audit values, ``handlers/policies.rs``, ``handlers/trace_filters.rs``);
``ERROR`` is no longer emitted by the pipeline and is mapped fail-closed to
403 (``verify.rs`` ``decision_to_status``); ``BORDERLINE`` is internal and
never the answer (``verify_pipeline.rs`` test
``promoted_decisions_are_terminal_not_escalating``).

pytest-compatible; also runnable standalone (``python tests/test_decisions.py``).
"""

import asyncio
import json
import logging
import os
import sys

import httpx

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from palveron import AsyncPalveron, Decision, Palveron, _parse_verify_response  # noqa: E402

# Every value the gateway can put into ``decision`` of a /api/v1/verify answer,
# with the HTTP status it is served with (verify.rs ``decision_to_status``).
GATEWAY_VERIFY_DECISIONS = {
    "PASSED": 200,
    "MODIFIED": 200,
    "ANONYMIZED": 200,
    "REDACTED": 200,
    "FLAGGED": 200,
    "PENDING_APPROVAL": 202,
    "BLOCKED": 403,
}

MASKED = "Kontakt [EMAIL_1], Passwort [PASSWORD_1]"


def _body(decision, output=""):
    return {
        "decision": decision,
        "output": output,
        "reason": "r",
        "trace_id": "tr_1",
        "integrity_hash": "h",
        "flare_status": "LOCAL_ONLY",
        "should_anchor": False,
    }


def test_every_gateway_decision_has_its_own_member():
    for value, status in GATEWAY_VERIFY_DECISIONS.items():
        r = _parse_verify_response(_body(value), 1.0, http_status=status)
        assert r.decision is not Decision.ERROR, value
        assert r.decision.value == value


def test_anonymized_and_redacted_carry_the_masked_text():
    for value in ("ANONYMIZED", "REDACTED"):
        r = _parse_verify_response(_body(value, MASKED), 1.0, http_status=200)
        assert r.decision == Decision(value)
        assert r.output == MASKED
        assert r.is_masked
        assert not r.is_allowed
        assert not r.is_blocked


def test_modified_is_masked_and_passed_is_not():
    assert _parse_verify_response(_body("MODIFIED", MASKED), 1.0, http_status=200).is_masked
    assert not _parse_verify_response(_body("PASSED", "x"), 1.0, http_status=200).is_masked


def test_unknown_decision_stays_error_never_a_pass():
    r = _parse_verify_response(_body("FUTURE_VARIANT_X", "x"), 1.0, http_status=200)
    assert r.decision is Decision.ERROR
    assert not r.is_allowed
    assert not r.is_masked


def _transport(decision):
    def handler(request):
        assert request.url.path == "/api/v1/verify"
        return httpx.Response(200, json=_body(decision, MASKED))

    return httpx.MockTransport(handler)


def test_sync_client_returns_anonymized_with_output():
    client = Palveron(api_key="pv_live_test", base_url="https://gw.test")
    client._client = httpx.Client(base_url="https://gw.test", transport=_transport("ANONYMIZED"))
    r = client.verify("Kontakt alice@example.com")
    assert r.decision is Decision.ANONYMIZED
    assert r.output == MASKED
    assert r.http_status == 200


def test_async_client_returns_redacted_with_output():
    async def run():
        client = AsyncPalveron(api_key="pv_live_test", base_url="https://gw.test")
        client._client = httpx.AsyncClient(base_url="https://gw.test", transport=_transport("REDACTED"))
        try:
            return await client.verify("password: hunter2hunter2")
        finally:
            await client.close()

    r = asyncio.run(run())
    assert r.decision is Decision.REDACTED
    assert r.output == MASKED


def test_metadata_agent_id_is_sent_unchanged():
    seen = []

    def handler(request):
        seen.append(json.loads(request.content))
        return httpx.Response(200, json=_body("PASSED", "x"))

    from palveron import VerifyRequest

    client = Palveron(api_key="pv_live_test", base_url="https://gw.test")
    client._client = httpx.Client(base_url="https://gw.test", transport=httpx.MockTransport(handler))
    client.verify(VerifyRequest(prompt="x", metadata={"agent_id": "agent-007"}))
    assert len(seen) == 1
    assert seen[0]["metadata"] == {"agent_id": "agent-007"}


class _Captured(logging.Handler):
    def __init__(self):
        super().__init__()
        self.messages = []

    def emit(self, record):
        self.messages.append(record.getMessage())


def _parse_logged(body, status):
    handler = _Captured()
    log = logging.getLogger("palveron")
    log.addHandler(handler)
    try:
        r = _parse_verify_response(body, 1.0, http_status=status)
    finally:
        log.removeHandler(handler)
    return r, handler.messages


def test_200_without_a_decision_is_error_never_a_pass():
    # A proxy or captive portal answering with JSON: no `decision` field.
    for body in ({"trace_id": "t"}, {}, {"decision": "", "output": "x"}, {"decision": None}):
        r, logged = _parse_logged(body, 200)
        assert r.decision is Decision.ERROR, body
        assert not r.is_allowed
        assert any("without a readable decision" in m for m in logged), body


def test_other_success_status_without_a_decision_is_error():
    for status in (201, 204, None):
        r, logged = _parse_logged({}, status)
        assert r.decision is Decision.ERROR, status
        assert logged, status


def test_202_403_429_without_a_decision_keep_their_mapping():
    # Counter-player: these statuses name an outcome on their own.
    expected = {202: Decision.PENDING_APPROVAL, 403: Decision.BLOCKED, 429: Decision.RATE_LIMITED}
    for status, decision in expected.items():
        r, logged = _parse_logged({}, status)
        assert r.decision is decision, status
        assert logged == [], status


def test_200_with_passed_is_still_passed():
    # Counter-player: a readable decision is read as before.
    r, logged = _parse_logged(_body("PASSED", "x"), 200)
    assert r.decision is Decision.PASSED
    assert r.is_allowed
    assert logged == []


def test_sync_client_200_without_decision_is_error():
    client = Palveron(api_key="pv_live_test", base_url="https://gw.test")
    client._client = httpx.Client(
        base_url="https://gw.test",
        transport=httpx.MockTransport(lambda request: httpx.Response(200, json={"status": "ok"})),
    )
    r = client.verify("hello")
    assert r.decision is Decision.ERROR
    assert not r.is_allowed
    assert r.http_status == 200


def test_reason_is_text_for_a_structured_error_body():
    body = {"error": {"code": "forbidden", "message": "Not allowed", "request_id": "req-9"}}
    r = _parse_verify_response(body, 1.0, http_status=403)
    assert isinstance(r.reason, str)
    assert r.reason == "Not allowed (code: forbidden, request_id: req-9)"
    assert r.decision is Decision.BLOCKED


def test_reason_is_text_for_partial_and_legacy_error_bodies():
    cases = {
        "Rate limit exceeded": {"error": "Rate limit exceeded"},
        "code: forbidden": {"error": {"code": "forbidden"}},
        "Nope": {"error": {"message": "Nope"}},
        "": {},
    }
    for expected, body in cases.items():
        r = _parse_verify_response(body, 1.0, http_status=403)
        assert isinstance(r.reason, str), body
        assert r.reason == expected, body


def test_body_reason_wins_over_error_text():
    # Counter-player: a verdict's own reason is passed through unchanged.
    r = _parse_verify_response({"decision": "BLOCKED", "reason": "rule x", "error": "e"}, 1.0, http_status=403)
    assert r.reason == "rule x"


def test_sync_client_403_error_body_gives_text_reason():
    body = {"error": {"code": "forbidden", "message": "Not allowed", "request_id": "req-9"}}
    client = Palveron(api_key="pv_live_test", base_url="https://gw.test")
    client._client = httpx.Client(
        base_url="https://gw.test",
        transport=httpx.MockTransport(lambda request: httpx.Response(403, json=body)),
    )
    r = client.verify("hello")
    assert r.reason == "Not allowed (code: forbidden, request_id: req-9)"


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("ok", name)
