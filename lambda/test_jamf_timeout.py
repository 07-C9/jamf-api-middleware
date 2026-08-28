# ABOUTME: Tests for the socket-timeout and per-invocation-deadline bounding in jamf.py.
# ABOUTME: Covers timeout selection, deadline derivation, error normalization, and deadline-aware retry.

import json
import urllib.error
import urllib.request

import pytest

import os

os.environ.setdefault("SECRETS_ARN", "arn:aws:secretsmanager:us-west-2:000000000000:secret:test")

import jamf

from unittest.mock import patch, MagicMock

MANAGEMENT_ID = "MGMT-UUID-1234-5678-ABCDEF012345"

FAKE_SECRETS = json.dumps({
    "jamf_url": "https://test.jamfcloud.com",
    "client_id": "fake-id",
    "client_secret": "fake-secret",
})


@pytest.fixture(autouse=True)
def _reset_jamf_caches():
    jamf._cached_secrets = None
    jamf._secrets_client = None
    jamf._cached_token = None
    _real_sleep = jamf._sleep
    jamf._sleep = lambda s: None
    yield
    jamf._cached_secrets = None
    jamf._secrets_client = None
    jamf._cached_token = None
    jamf._sleep = _real_sleep


def _mock_secrets_client():
    client = MagicMock()
    client.get_secret_value.return_value = {"SecretString": FAKE_SECRETS}
    return client


def _make_http_response(data, status=200):
    resp = MagicMock()
    resp.status = status
    resp.read.return_value = data
    resp.__enter__ = lambda s: s
    resp.__exit__ = MagicMock(return_value=False)
    return resp


# --- socket timeout selection ---


@patch("jamf.urllib.request.urlopen")
def test_urlopen_json_uses_http_timeout_when_no_deadline(mock_urlopen):
    mock_urlopen.side_effect = [_make_http_response(json.dumps({"ok": True}).encode())]
    req = urllib.request.Request("https://test.jamfcloud.com/x")

    result = jamf._urlopen_json(req, None)

    assert result == {"ok": True}
    assert mock_urlopen.call_args.kwargs["timeout"] == jamf._HTTP_TIMEOUT


def test_call_timeout_with_no_deadline_is_http_timeout():
    assert jamf._call_timeout(None) == jamf._HTTP_TIMEOUT


@patch("jamf.time")
def test_call_timeout_shrinks_to_remaining_budget(mock_time):
    mock_time.time.return_value = 1000.0
    assert jamf._call_timeout(1003.0) == 3.0  # 3s left, under the per-call cap


@patch("jamf.time")
def test_call_timeout_floors_at_min_attempt_budget(mock_time):
    mock_time.time.return_value = 1000.0
    assert jamf._call_timeout(1000.2) == jamf._MIN_ATTEMPT_BUDGET  # 0.2s floored up


@patch("jamf.time")
def test_call_timeout_caps_at_http_timeout(mock_time):
    mock_time.time.return_value = 1000.0
    assert jamf._call_timeout(1100.0) == jamf._HTTP_TIMEOUT  # 100s left, capped


# --- deadline derivation from the Lambda context ---


def test_deadline_from_context_none_when_context_cannot_report():
    assert jamf.deadline_from_context(object()) is None


@patch("jamf.time")
def test_deadline_from_context_uses_remaining_time(mock_time):
    mock_time.time.return_value = 1000.0
    ctx = MagicMock()
    ctx.get_remaining_time_in_millis.return_value = 8000  # 8s remaining
    # min(8, 29) - 4 margin = 4s usable
    assert jamf.deadline_from_context(ctx) == 1004.0


@patch("jamf.time")
def test_deadline_from_context_capped_under_apigw_timeout(mock_time):
    mock_time.time.return_value = 1000.0
    ctx = MagicMock()
    ctx.get_remaining_time_in_millis.return_value = 300000  # 300s (Lambda timeout raised high)
    # capped at APIGW 29 - 4 margin = 25s
    assert jamf.deadline_from_context(ctx) == 1025.0


def test_deadline_from_context_none_on_unusable_getter():
    ctx = MagicMock()
    ctx.get_remaining_time_in_millis.return_value = "not a number"
    assert jamf.deadline_from_context(ctx) is None


# --- error normalization: a read-phase failure is a bare OSError, not a URLError ---


@patch("jamf.urllib.request.urlopen")
def test_urlopen_json_normalizes_read_phase_timeout_to_urlerror(mock_urlopen):
    mock_urlopen.side_effect = TimeoutError("read timed out")
    req = urllib.request.Request("https://test.jamfcloud.com/x")

    with pytest.raises(urllib.error.URLError) as exc_info:
        jamf._urlopen_json(req, None)

    assert type(exc_info.value) is urllib.error.URLError  # not a bare TimeoutError


@patch("jamf.urllib.request.urlopen")
def test_urlopen_json_normalizes_connection_reset_to_urlerror(mock_urlopen):
    mock_urlopen.side_effect = ConnectionResetError("reset")
    req = urllib.request.Request("https://test.jamfcloud.com/x")

    with pytest.raises(urllib.error.URLError):
        jamf._urlopen_json(req, None)


@patch("jamf.urllib.request.urlopen")
def test_urlopen_json_preserves_httperror_status(mock_urlopen):
    mock_urlopen.side_effect = urllib.error.HTTPError(
        url="https://test.jamfcloud.com/x",
        code=503, msg="Service Unavailable", hdrs=None, fp=None,
    )
    req = urllib.request.Request("https://test.jamfcloud.com/x")

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        jamf._urlopen_json(req, None)

    assert exc_info.value.code == 503  # status survives normalization


# --- deadline-aware retry ---


@patch("jamf.time")
def test_retry_raises_without_calling_fn_when_deadline_passed(mock_time):
    mock_time.time.return_value = 1000.0
    calls = []

    def fn():
        calls.append(1)
        return "ok"

    with pytest.raises(urllib.error.URLError):
        jamf._retry_idempotent(fn, deadline=999.0)  # already past

    assert calls == []  # never even attempted


@patch("jamf.time")
def test_retry_stops_early_when_budget_cannot_cover_next_attempt(mock_time):
    mock_time.time.return_value = 1000.0
    calls = []

    def fn():
        calls.append(1)
        raise urllib.error.URLError("transient")

    # 1.4s budget: room for one attempt, not for backoff (0.5) + min budget (1.0) before a retry
    with pytest.raises(urllib.error.URLError):
        jamf._retry_idempotent(fn, deadline=1001.4)

    assert len(calls) == 1


@patch("jamf.time")
def test_retry_succeeds_within_budget(mock_time):
    mock_time.time.return_value = 1000.0
    calls = []

    def fn():
        calls.append(1)
        if len(calls) < 2:
            raise urllib.error.URLError("transient")
        return "ok"

    assert jamf._retry_idempotent(fn, deadline=1100.0) == "ok"
    assert len(calls) == 2


def test_retry_never_exceeds_max_attempts():
    calls = []

    def fn():
        calls.append(1)
        raise urllib.error.URLError("transient")

    with pytest.raises(urllib.error.URLError):
        jamf._retry_idempotent(fn)  # no deadline -> bounded only by _MAX_ATTEMPTS

    assert len(calls) == jamf._MAX_ATTEMPTS


# --- erase safety: the destructive write is normalized but NEVER retried ---


@patch("jamf.urllib.request.urlopen")
def test_erase_not_retried_on_read_phase_timeout(mock_urlopen):
    mock_urlopen.side_effect = TimeoutError("read timed out")

    with pytest.raises(urllib.error.URLError):
        jamf.send_mdm_command("https://test.jamfcloud.com", "tok", MANAGEMENT_ID,
                              {"commandType": "ERASE_DEVICE"})

    assert mock_urlopen.call_count == 1  # exactly one attempt, even after normalization


# --- regression guards on the retry control flow ---


def test_retry_does_not_retry_non_retryable_status():
    """A status outside _RETRY_STATUSES (here 404) is raised on the first attempt, never retried -
    guards the _retry_idempotent rewrite against a future 'non-retryable status got retried' bug."""
    calls = []
    err = urllib.error.HTTPError(url="https://test.jamfcloud.com/x", code=404,
                                 msg="Not Found", hdrs=None, fp=None)

    def fn():
        calls.append(1)
        raise err

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        jamf._retry_idempotent(fn)

    assert exc_info.value.code == 404
    assert len(calls) == 1


@patch("jamf.urllib.request.urlopen")
def test_urlopen_json_propagates_json_decode_error(mock_urlopen):
    """A malformed 2xx body raises JSONDecodeError (a ValueError, not OSError), so normalization must
    NOT swallow it - it has to propagate so the handler's last-resort guard can turn it into a 500."""
    mock_urlopen.side_effect = [_make_http_response(b"{ not valid json")]
    req = urllib.request.Request("https://test.jamfcloud.com/x")

    with pytest.raises(json.JSONDecodeError):
        jamf._urlopen_json(req, None)
