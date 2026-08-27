# ABOUTME: Tests for the jamf.py Jamf Pro API client module.
# ABOUTME: Covers credential loading, token acquisition, device validation, and MDM command dispatch.

import json
import os
import urllib.error

import pytest

os.environ.setdefault("SECRETS_ARN", "arn:aws:secretsmanager:us-west-2:000000000000:secret:test")

import jamf

from unittest.mock import patch, MagicMock, call

DEVICE_SERIAL = "ABCD1234567"
DEVICE_UDID = "12345678-1234-1234-1234-123456789ABC"
MANAGEMENT_ID = "MGMT-UUID-1234-5678-ABCDEF012345"

FAKE_SECRETS = json.dumps({
    "jamf_url": "https://test.jamfcloud.com",
    "client_id": "fake-id",
    "client_secret": "fake-secret",
})

FAKE_TOKEN_RESPONSE = json.dumps({"access_token": "fake-bearer-token"}).encode()

FAKE_INVENTORY_RESPONSE = json.dumps({
    "totalCount": 1,
    "results": [{
        "id": "42",
        "udid": DEVICE_UDID,
        "general": {
            "managementId": MANAGEMENT_ID,
        },
        "hardware": {
            "serialNumber": DEVICE_SERIAL,
        },
        "security": {
            "bootstrapTokenEscrowedStatus": "ESCROWED",
        },
    }],
}).encode()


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


@patch("jamf._get_secrets_client")
@patch("jamf.urllib.request.urlopen")
def test_validate_device_returns_context_on_success(mock_urlopen, mock_get_client):
    mock_get_client.return_value = _mock_secrets_client()
    mock_urlopen.side_effect = [
        _make_http_response(FAKE_TOKEN_RESPONSE),
        _make_http_response(FAKE_INVENTORY_RESPONSE),
    ]

    ctx, err = jamf.validate_device(DEVICE_SERIAL, DEVICE_UDID)

    assert err is None
    assert ctx is not None
    assert ctx["token"] == "fake-bearer-token"
    assert ctx["jamf_url"] == "https://test.jamfcloud.com"
    assert ctx["device"]["udid"] == DEVICE_UDID


@patch("jamf._get_secrets_client")
@patch("jamf.urllib.request.urlopen")
def test_validate_device_returns_error_on_auth_failure(mock_urlopen, mock_get_client):
    mock_get_client.return_value = _mock_secrets_client()
    error = urllib.error.HTTPError(
        url="https://test.jamfcloud.com/api/oauth/token",
        code=401, msg="Unauthorized", hdrs=None, fp=None,
    )
    mock_urlopen.side_effect = [error]

    ctx, err = jamf.validate_device(DEVICE_SERIAL, DEVICE_UDID)

    assert ctx is None
    assert err is not None
    assert err["code"] == "JAMF_AUTH_FAILED"


@patch("jamf._get_secrets_client")
@patch("jamf.urllib.request.urlopen")
def test_validate_device_returns_error_when_not_found(mock_urlopen, mock_get_client):
    mock_get_client.return_value = _mock_secrets_client()
    empty_inventory = json.dumps({"totalCount": 0, "results": []}).encode()
    mock_urlopen.side_effect = [
        _make_http_response(FAKE_TOKEN_RESPONSE),
        _make_http_response(empty_inventory),
    ]

    ctx, err = jamf.validate_device(DEVICE_SERIAL, DEVICE_UDID)

    assert ctx is None
    assert err is not None
    assert err["code"] == "DEVICE_NOT_FOUND"


@patch("jamf._get_secrets_client")
@patch("jamf.urllib.request.urlopen")
def test_validate_device_returns_error_on_udid_mismatch(mock_urlopen, mock_get_client):
    mock_get_client.return_value = _mock_secrets_client()
    wrong_udid_inventory = json.dumps({
        "totalCount": 1,
        "results": [{
            "id": "42",
            "udid": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
            "general": {"managementId": MANAGEMENT_ID},
            "hardware": {"serialNumber": DEVICE_SERIAL},
            "security": {"bootstrapTokenEscrowedStatus": "ESCROWED"},
        }],
    }).encode()
    mock_urlopen.side_effect = [
        _make_http_response(FAKE_TOKEN_RESPONSE),
        _make_http_response(wrong_udid_inventory),
    ]

    ctx, err = jamf.validate_device(DEVICE_SERIAL, DEVICE_UDID)

    assert ctx is None
    assert err is not None
    assert err["code"] == "UDID_MISMATCH"


@patch("jamf._get_secrets_client")
@patch("jamf.urllib.request.urlopen")
def test_validate_device_returns_error_on_lookup_failure(mock_urlopen, mock_get_client):
    mock_get_client.return_value = _mock_secrets_client()
    error = urllib.error.HTTPError(
        url="https://test.jamfcloud.com/api/v1/computers-inventory",
        code=500, msg="Internal Server Error", hdrs=None, fp=None,
    )
    # The lookup is idempotent, so a transient 5xx is retried; here every attempt fails.
    mock_urlopen.side_effect = [
        _make_http_response(FAKE_TOKEN_RESPONSE),
        error, error, error,
    ]

    ctx, err = jamf.validate_device(DEVICE_SERIAL, DEVICE_UDID)

    assert ctx is None
    assert err is not None
    assert err["code"] == "LOOKUP_FAILED"
    assert mock_urlopen.call_count == 1 + jamf._MAX_ATTEMPTS  # 1 token + 3 lookup attempts


@patch("jamf._get_secrets_client")
@patch("jamf.urllib.request.urlopen")
def test_send_mdm_command_posts_correct_payload(mock_urlopen, mock_get_client):
    mock_get_client.return_value = _mock_secrets_client()
    cmd_response = json.dumps({"id": "cmd-999"}).encode()
    mock_urlopen.side_effect = [_make_http_response(cmd_response)]

    command_data = {
        "commandType": "ERASE_DEVICE",
        "pin": "000000",
        "obliterationBehavior": "DoNotObliterate",
    }
    jamf.send_mdm_command(
        "https://test.jamfcloud.com",
        "fake-bearer-token",
        MANAGEMENT_ID,
        command_data,
    )

    assert mock_urlopen.call_count == 1
    request_obj = mock_urlopen.call_args[0][0]
    assert request_obj.get_full_url() == "https://test.jamfcloud.com/api/v2/mdm/commands"
    assert request_obj.get_method() == "POST"
    payload = json.loads(request_obj.data)
    assert payload["clientData"][0]["managementId"] == MANAGEMENT_ID
    assert payload["commandData"]["commandType"] == "ERASE_DEVICE"
    assert payload["commandData"]["pin"] == "000000"
    assert payload["commandData"]["obliterationBehavior"] == "DoNotObliterate"


# --- token caching + retry hardening ---


@patch("jamf._get_secrets_client")
@patch("jamf.urllib.request.urlopen")
def test_token_is_cached_and_reused(mock_urlopen, mock_get_client):
    mock_get_client.return_value = _mock_secrets_client()
    token_resp = json.dumps({"access_token": "cached-tok", "expires_in": 1200}).encode()
    mock_urlopen.side_effect = [_make_http_response(token_resp)]

    t1 = jamf._get_token("https://test.jamfcloud.com", "id", "secret")
    t2 = jamf._get_token("https://test.jamfcloud.com", "id", "secret")

    assert t1 == t2 == "cached-tok"
    assert mock_urlopen.call_count == 1  # minted once, then served from cache


@patch("jamf._get_secrets_client")
@patch("jamf.urllib.request.urlopen")
def test_transient_lookup_error_is_retried_then_succeeds(mock_urlopen, mock_get_client):
    mock_get_client.return_value = _mock_secrets_client()
    error = urllib.error.HTTPError(
        url="https://test.jamfcloud.com/api/v1/computers-inventory",
        code=503, msg="Service Unavailable", hdrs=None, fp=None,
    )
    mock_urlopen.side_effect = [
        _make_http_response(FAKE_TOKEN_RESPONSE),
        error,                                         # first lookup attempt fails transiently
        _make_http_response(FAKE_INVENTORY_RESPONSE),  # retry succeeds
    ]

    ctx, err = jamf.validate_device(DEVICE_SERIAL, DEVICE_UDID)

    assert err is None
    assert ctx is not None
    assert mock_urlopen.call_count == 3  # token + 2 lookup attempts


@patch("jamf._get_secrets_client")
@patch("jamf.urllib.request.urlopen")
def test_lookup_retries_a_network_urlerror(mock_urlopen, mock_get_client):
    mock_get_client.return_value = _mock_secrets_client()
    mock_urlopen.side_effect = [
        _make_http_response(FAKE_TOKEN_RESPONSE),
        urllib.error.URLError("connection reset"),
        _make_http_response(FAKE_INVENTORY_RESPONSE),
    ]

    ctx, err = jamf.validate_device(DEVICE_SERIAL, DEVICE_UDID)

    assert err is None
    assert ctx is not None


@patch("jamf._get_secrets_client")
@patch("jamf.urllib.request.urlopen")
def test_erase_command_is_never_retried(mock_urlopen, mock_get_client):
    """Safety: a destructive write must not be retried - a 5xx after Jamf accepted the
    command could otherwise send a second wipe."""
    mock_get_client.return_value = _mock_secrets_client()
    error = urllib.error.HTTPError(
        url="https://test.jamfcloud.com/api/v2/mdm/commands",
        code=500, msg="Internal Server Error", hdrs=None, fp=None,
    )
    mock_urlopen.side_effect = [error]

    with pytest.raises(urllib.error.HTTPError):
        jamf.send_mdm_command("https://test.jamfcloud.com", "tok", MANAGEMENT_ID,
                              {"commandType": "ERASE_DEVICE"})

    assert mock_urlopen.call_count == 1  # exactly one attempt, no retry


@patch("jamf._get_secrets_client")
@patch("jamf.urllib.request.urlopen")
def test_stale_token_401_triggers_refresh_and_retry(mock_urlopen, mock_get_client):
    mock_get_client.return_value = _mock_secrets_client()
    unauth = urllib.error.HTTPError(
        url="https://test.jamfcloud.com/api/v1/computers-inventory",
        code=401, msg="Unauthorized", hdrs=None, fp=None,
    )
    mock_urlopen.side_effect = [
        _make_http_response(FAKE_TOKEN_RESPONSE),      # initial token
        unauth,                                        # lookup rejects the (stale) token
        _make_http_response(FAKE_TOKEN_RESPONSE),      # forced re-mint
        _make_http_response(FAKE_INVENTORY_RESPONSE),  # lookup now succeeds
    ]

    ctx, err = jamf.validate_device(DEVICE_SERIAL, DEVICE_UDID)

    assert err is None
    assert ctx is not None
    assert mock_urlopen.call_count == 4
