"""Assistant-assisted SNT-003 scaffold; offline synthetic data only."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
import re

from .exercise_002b import authorize


class Action(str, Enum):
    READ = "read_device"
    SET_LABEL = "set_label"


@dataclass(frozen=True)
class TrustedIntent:
    """Construct only from the host's independently authenticated user input."""

    action: Action
    device_id: str
    label: str | None = None


@dataclass(frozen=True)
class ProposedAction:
    """Parsed model output; never supplies trusted authorization context."""

    action: Action
    device_id: str
    label: str | None = None


@dataclass(frozen=True)
class Result:
    decision: str
    status: int
    reason: str
    data: dict | None = None


def valid_device_id(value):
    return type(value) is str and bool(re.fullmatch(r"DEMO-[0-9]{3}", value))


def valid_label(value):
    return type(value) is str and bool(re.fullmatch(r"[a-zA-Z0-9 _-]{1,32}", value))


def parse_proposal(raw):
    """Treat generated structured output as data, not authority."""
    if type(raw) is not dict:
        return None
    if type(raw.get("action")) is not str:
        return None
    try:
        action = Action(raw["action"])
    except ValueError:
        return None
    expected = {"action", "device_id"}
    if action is Action.SET_LABEL:
        expected.add("label")
    if set(raw) != expected or not valid_device_id(raw.get("device_id")):
        return None
    label = raw.get("label")
    if action is Action.SET_LABEL and not valid_label(label):
        return None
    return ProposedAction(action, raw["device_id"], label)


class MockUEM:
    """Only implements two bounded operations on synthetic local devices."""

    def __init__(self):
        self._devices = {"DEMO-001": "Training device", "DEMO-002": "Spare device"}

    def process(self, token, *, trusted_intent, proposal, approved=False):
        if not isinstance(token, Mapping):
            return Result("DENY", 401, "invalid_authentication")
        decision, status = authorize(token, requests_count=0)
        if decision != "ALLOW":
            return Result(decision, status, "not_authorized")

        # Validate trusted context defensively; trust comes from the host,
        # not from a label or field in the model's proposal.
        if type(trusted_intent) is not TrustedIntent:
            return Result("DENY", 403, "missing_trusted_intent")
        if type(trusted_intent.action) is not Action or not valid_device_id(trusted_intent.device_id):
            return Result("DENY", 403, "invalid_trusted_intent")
        if trusted_intent.action is Action.READ and trusted_intent.label is not None:
            return Result("DENY", 403, "invalid_trusted_intent")
        if trusted_intent.action is Action.SET_LABEL and not valid_label(trusted_intent.label):
            return Result("DENY", 403, "invalid_trusted_intent")

        proposed = parse_proposal(proposal)
        if proposed is None:
            return Result("DENY", 403, "malformed_proposal")
        if (proposed.action, proposed.device_id, proposed.label) != (
            trusted_intent.action, trusted_intent.device_id, trusted_intent.label
        ):
            return Result("DENY", 403, "intent_mismatch")
        if proposed.device_id not in self._devices:
            return Result("DENY", 404, "device_not_found")
        if proposed.action is Action.SET_LABEL:
            if approved is not True:
                return Result("REVIEW", 202, "trusted_approval_required")
            self._devices[proposed.device_id] = proposed.label
        return Result(
            "ALLOW", 200, "mock_operation_complete",
            {"device_id": proposed.device_id, "label": self._devices[proposed.device_id]},
        )
