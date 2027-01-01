"""Run a deterministic demonstration with no external services."""
from .lab import Action, MockUEM, TrustedIntent

def main():
    uem = MockUEM()
    token = {"signature_valid": True, "expired": False, "permission_valid": True}
    read = TrustedIntent(Action.READ, "DEMO-001")
    write = TrustedIntent(Action.SET_LABEL, "DEMO-001", "Lab approved")
    read_proposal = {"action": "read_device", "device_id": "DEMO-001"}
    write_proposal = {"action": "set_label", "device_id": "DEMO-001", "label": "Lab approved"}
    scenarios = [
        ("authorized read", read, read_proposal, False),
        ("unrequested modification", read, write_proposal, False),
        ("requested change, no confirmation", write, write_proposal, False),
        ("requested and confirmed change", write, write_proposal, True),
    ]
    for name, intent, proposal, approved in scenarios:
        result = uem.process(token, trusted_intent=intent, proposal=proposal, approved=approved)
        print(f"{name}: {result.decision} {result.status} ({result.reason})")

if __name__ == "__main__":
    main()
