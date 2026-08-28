# ABOUTME: Jamf Pro API client for authenticating, looking up devices, and sending MDM commands.
# ABOUTME: Used by Lambda action handlers to share credential loading, token acquisition, and device validation logic.

import json
import logging
import os
import time
import urllib.error
import urllib.parse
import urllib.request

logger = logging.getLogger(__name__)

_secrets_client = None
_cached_secrets = None
_cached_token = None  # {"token": str, "expires_at": epoch seconds}

# Transient Jamf failures worth retrying for IDEMPOTENT calls only (never the erase command).
_RETRY_STATUSES = {429, 500, 502, 503, 504}
_MAX_ATTEMPTS = 3
_BACKOFF_BASE = 0.5          # seconds; doubled each retry (0.5, 1.0)
_TOKEN_SAFETY_MARGIN = 60    # refresh a cached token this many seconds before it expires

# Every Jamf HTTP call is bounded so a slow or hanging Jamf cannot block the Lambda to its 30s kill.
_HTTP_TIMEOUT = 10.0         # hard socket timeout (seconds) on a single Jamf call
_APIGW_TIMEOUT = 29.0        # API Gateway REST integration hard timeout; return before this regardless
                             # of the Lambda's own configured timeout
_DEADLINE_MARGIN = 4.0       # budget (seconds) left unused so a clean error returns before the ceiling
_MIN_ATTEMPT_BUDGET = 1.0    # never start a Jamf call with less than this many seconds of budget left


def _sleep(seconds):
    # Isolated so tests can stub the backoff without waiting.
    time.sleep(seconds)


def deadline_from_context(context):
    """Epoch seconds by which the middleware must return, or None if the Lambda context cannot report
    its remaining time. The budget is the SMALLER of the Lambda's remaining time and API Gateway's
    integration timeout, minus _DEADLINE_MARGIN - so a clean logged error returns before whichever
    ceiling comes first, even if the Lambda's own timeout is later raised above API Gateway's."""
    getter = getattr(context, "get_remaining_time_in_millis", None)
    if not callable(getter):
        return None
    try:
        budget = min(getter() / 1000.0, _APIGW_TIMEOUT)
    except (TypeError, ValueError):
        return None
    return time.time() + budget - _DEADLINE_MARGIN


def _call_timeout(deadline):
    """Socket timeout for the next Jamf call: the per-call cap, shrunk to fit the remaining budget but
    never below _MIN_ATTEMPT_BUDGET. With no deadline, every call is still capped at _HTTP_TIMEOUT."""
    if deadline is None:
        return _HTTP_TIMEOUT
    return max(_MIN_ATTEMPT_BUDGET, min(_HTTP_TIMEOUT, deadline - time.time()))


def _urlopen_json(req, deadline):
    """Open req with a bounded socket timeout and parse the JSON response. A read-phase socket timeout
    or connection drop surfaces as a bare OSError (urllib wraps only the request-send phase), so it is
    normalized here to a URLError - matching send-phase behavior so the retry and the callers' URLError
    handling apply uniformly. HTTPError passes through unchanged, keeping its status code."""
    try:
        with urllib.request.urlopen(req, timeout=_call_timeout(deadline)) as resp:
            return json.loads(resp.read())
    except urllib.error.URLError:
        raise
    except OSError as e:
        raise urllib.error.URLError(e) from e


def _retry_idempotent(fn, deadline=None):
    """Call fn(); retry on transient Jamf failures (429/5xx, URLError) with backoff, but never past
    the invocation deadline. When the budget runs out, raise the last transient error so the caller
    returns a clean, logged 5xx instead of letting the Lambda ride to its own 30s timeout.

    ONLY for idempotent operations (token mint, inventory read). NEVER wrap a destructive,
    non-idempotent write (the erase MDM command): a 5xx after Jamf already accepted the command
    would make a retry send a second wipe.
    """
    attempt = 1
    while True:
        if deadline is not None and deadline - time.time() <= _MIN_ATTEMPT_BUDGET:
            raise urllib.error.URLError("jamf-middleware budget exhausted before Jamf responded")
        try:
            return fn()
        except urllib.error.HTTPError as e:
            if e.code not in _RETRY_STATUSES or attempt >= _MAX_ATTEMPTS:
                raise
            last = e
        except urllib.error.URLError as e:
            if attempt >= _MAX_ATTEMPTS:
                raise
            last = e
        backoff = _BACKOFF_BASE * (2 ** (attempt - 1))
        if deadline is not None and deadline - time.time() <= backoff + _MIN_ATTEMPT_BUDGET:
            raise last
        _sleep(backoff)
        attempt += 1


def _get_secrets_client():
    global _secrets_client
    if _secrets_client is None:
        import boto3
        _secrets_client = boto3.client("secretsmanager", region_name="us-west-2")
    return _secrets_client


def _get_credentials():
    global _cached_secrets
    if _cached_secrets is not None:
        return _cached_secrets
    client = _get_secrets_client()
    secret_arn = os.environ["SECRETS_ARN"]
    resp = client.get_secret_value(SecretId=secret_arn)
    _cached_secrets = json.loads(resp["SecretString"])
    return _cached_secrets


def _get_token(jamf_url, client_id, client_secret, force=False, deadline=None):
    """Return a bearer token, reusing a cached one across warm invocations until it nears
    expiry. Caching cuts calls to Jamf's rate-limited token endpoint during bursts. Pass
    force=True to bypass the cache after a 401 (token revoked/expired early)."""
    global _cached_token
    if not force and _cached_token and _cached_token["expires_at"] - _TOKEN_SAFETY_MARGIN > time.time():
        return _cached_token["token"]

    def _mint():
        token_url = f"{jamf_url}/api/oauth/token"
        body = urllib.parse.urlencode({
            "client_id": client_id,
            "client_secret": client_secret,
            "grant_type": "client_credentials",
        }).encode()
        req = urllib.request.Request(token_url, data=body)
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
        return _urlopen_json(req, deadline)

    payload = _retry_idempotent(_mint, deadline=deadline)
    _cached_token = {
        "token": payload["access_token"],
        "expires_at": time.time() + int(payload.get("expires_in", 0)),
    }
    return _cached_token["token"]


def request(url, token, data=None, method="GET", retry=False, deadline=None):
    """Raises urllib.error.HTTPError on HTTP errors, json.JSONDecodeError on malformed responses.

    retry=True wraps the call in _retry_idempotent - use ONLY for idempotent calls (GET/PATCH-set).
    Leave retry=False (default) for non-idempotent writes such as the erase MDM command.
    """
    def _do():
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        body = json.dumps(data).encode() if data else None
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        return _urlopen_json(req, deadline)

    return _retry_idempotent(_do, deadline=deadline) if retry else _do()


def _lookup_device(jamf_url, token, serial, deadline=None):
    encoded_filter = urllib.parse.quote(f'hardware.serialNumber=="{serial}"')
    url = (
        f"{jamf_url}/api/v1/computers-inventory"
        f"?section=GENERAL&section=SECURITY"
        f"&filter={encoded_filter}"
    )
    return request(url, token, retry=True, deadline=deadline)


def validate_device(serial, udid, deadline=None):
    """Authenticate with Jamf, look up the device by serial, and verify the UDID matches.

    Returns (context_dict, None) on success where context_dict contains:
      - token: the Jamf bearer token
      - jamf_url: the Jamf Pro base URL
      - device: the device record from computers-inventory

    Returns (None, error_dict) on failure where error_dict contains:
      - status_code, code, message
    """
    creds = _get_credentials()
    jamf_url = creds["jamf_url"]

    try:
        token = _get_token(jamf_url, creds["client_id"], creds["client_secret"], deadline=deadline)
    except (urllib.error.HTTPError, urllib.error.URLError) as e:
        logger.error("Jamf auth failed: %s", e)
        return None, {"status_code": 500, "code": "JAMF_AUTH_FAILED",
                      "message": "Failed to authenticate with Jamf Pro"}

    try:
        inventory = _lookup_device(jamf_url, token, serial, deadline=deadline)
    except urllib.error.HTTPError as e:
        if e.code == 401:
            # Cached token was revoked/expired early: re-mint once and retry the lookup.
            try:
                token = _get_token(jamf_url, creds["client_id"], creds["client_secret"], force=True, deadline=deadline)
                inventory = _lookup_device(jamf_url, token, serial, deadline=deadline)
            except (urllib.error.HTTPError, urllib.error.URLError) as e2:
                logger.error("Device lookup failed after token refresh: %s", e2)
                return None, {"status_code": 500, "code": "LOOKUP_FAILED",
                              "message": "Failed to query Jamf inventory"}
        else:
            logger.error("Device lookup failed: %d %s", e.code, e.reason)
            return None, {"status_code": 500, "code": "LOOKUP_FAILED",
                          "message": "Failed to query Jamf inventory"}
    except urllib.error.URLError as e:
        logger.error("Device lookup failed (network): %s", e)
        return None, {"status_code": 500, "code": "LOOKUP_FAILED",
                      "message": "Failed to query Jamf inventory"}

    if inventory.get("totalCount", 0) == 0:
        logger.info("Device not found: serial=%s", serial)
        return None, {"status_code": 404, "code": "DEVICE_NOT_FOUND",
                      "message": "Device not found in Jamf inventory"}

    device = inventory["results"][0]
    device_udid = device.get("udid", "")

    if device_udid.upper() != udid.upper():
        logger.warning("UDID mismatch: expected=%s got=%s serial=%s", udid, device_udid, serial)
        return None, {"status_code": 403, "code": "UDID_MISMATCH",
                      "message": "Device identity verification failed"}

    return {"token": token, "jamf_url": jamf_url, "device": device}, None


def send_mdm_command(jamf_url, token, management_id, command_data, deadline=None):
    """Send an MDM command to a device via the v2 MDM commands endpoint.

    NOT retried on failure (retry=False): this is a non-idempotent, destructive write. A 5xx
    returned after Jamf already accepted an ERASE_DEVICE would make a retry send a second wipe.
    """
    url = f"{jamf_url}/api/v2/mdm/commands"
    payload = {
        "clientData": [{"managementId": management_id}],
        "commandData": command_data,
    }
    return request(url, token, data=payload, method="POST", retry=False, deadline=deadline)
