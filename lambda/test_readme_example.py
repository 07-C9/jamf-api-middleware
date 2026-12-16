# ABOUTME: Runs the README's "Adding an action" example handler through the real dispatcher.
# ABOUTME: Guards the documented extension pattern against drifting from the handler signature.

import json
import pathlib
import re
from unittest.mock import patch

import lambda_function

README = pathlib.Path(__file__).resolve().parent.parent / "README.md"


class _Context:
    def get_remaining_time_in_millis(self):
        return 30000


def _example_handler_source():
    text = README.read_text()
    section = text.split("## Adding an action", 1)[1]
    block = re.search(r"```python\n(.*?)```", section, re.S).group(1)
    return block.split("\nACTIONS = {", 1)[0]


def test_readme_example_handler_runs_through_dispatcher_with_deadline():
    namespace = dict(vars(lambda_function))
    exec(_example_handler_source(), namespace)
    handler = namespace["_handle_yourthing"]

    seen = {}

    def fake_validate(serial, udid, deadline=None, **kwargs):
        seen["deadline"] = deadline
        return None, {"status_code": 404, "code": "DEVICE_NOT_FOUND", "message": "not found"}

    actions = dict(lambda_function.ACTIONS, yourthing=handler)
    event = {"body": json.dumps({
        "serial": "ABCD1234567",
        "udid": "12345678-1234-1234-1234-123456789ABC",
        "action": "yourthing",
    })}
    with patch.object(lambda_function, "ACTIONS", actions), \
         patch.object(lambda_function.jamf, "validate_device", side_effect=fake_validate):
        resp = lambda_function.lambda_handler(event, _Context())

    assert resp["statusCode"] == 404
    assert json.loads(resp["body"])["code"] == "DEVICE_NOT_FOUND"
    assert seen["deadline"] is not None
