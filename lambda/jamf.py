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


def _sleep(seconds):
    # Isolated so tests can stub the backoff without waiting.
    time.sleep(seconds)


def _retry_idempotent(fn):
    """Call fn(); retry on transient Jamf failures (429/5xx, URLError) with backoff.

    ONLY for idempotent operations (token mint, inventory read). NEVER wrap a destructive,
    non-idempotent write (the erase MDM command): a 5xx returned after Jamf already accepted
    the command would make a retry send a second wipe.
    """
    attempt = 1
    while True:
        try:
            return fn()
        except urllib.error.HTTPError as e:
            if e.code in _RETRY_STATUSES and attempt < _MAX_ATTEMPTS:
                _sleep(_BACKOFF_BASE * (2 ** (attempt - 1)))
                attempt += 1
                continue
            raise
        except urllib.error.URLError:
            # Connection/DNS/timeout before a response - safe to retry an idempotent call.
            if attempt < _MAX_ATTEMPTS:
                _sleep(_BACKOFF_BASE * (2 ** (attempt - 1)))
                attempt += 1
                continue
            raise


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


def _get_token(jamf_url, client_id, client_secret, force=False):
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
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read())

    payload = _retry_idempotent(_mint)
    _cached_token = {
        "token": payload["access_token"],
        "expires_at": time.time() + int(payload.get("expires_in", 0)),
    }
    return _cached_token["token"]


def request(url, token, data=None, method="GET", retry=False):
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
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read())

    return _retry_idempotent(_do) if retry else _do()


def _lookup_device(jamf_url, token, serial):
    encoded_filter = urllib.parse.quote(f'hardware.serialNumber=="{serial}"')
    url = (
        f"{jamf_url}/api/v1/computers-inventory"
        f"?section=GENERAL&section=SECURITY"
        f"&filter={encoded_filter}"
    )
    return request(url, token, retry=True)


def validate_device(serial, udid):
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
        token = _get_token(jamf_url, creds["client_id"], creds["client_secret"])
    except (urllib.error.HTTPError, urllib.error.URLError) as e:
        logger.error("Jamf auth failed: %s", e)
        return None, {"status_code": 500, "code": "JAMF_AUTH_FAILED",
                      "message": "Failed to authenticate with Jamf Pro"}

    try:
        inventory = _lookup_device(jamf_url, token, serial)
    except urllib.error.HTTPError as e:
        if e.code == 401:
            # Cached token was revoked/expired early: re-mint once and retry the lookup.
            try:
                token = _get_token(jamf_url, creds["client_id"], creds["client_secret"], force=True)
                inventory = _lookup_device(jamf_url, token, serial)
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


def send_mdm_command(jamf_url, token, management_id, command_data):
    """Send an MDM command to a device via the v2 MDM commands endpoint.

    NOT retried on failure (retry=False): this is a non-idempotent, destructive write. A 5xx
    returned after Jamf already accepted an ERASE_DEVICE would make a retry send a second wipe.
    """
    url = f"{jamf_url}/api/v2/mdm/commands"
    payload = {
        "clientData": [{"managementId": management_id}],
        "commandData": command_data,
    }
    return request(url, token, data=payload, method="POST", retry=False)
