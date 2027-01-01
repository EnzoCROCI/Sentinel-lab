import unittest

from sentinel.exercise_002b import authorize
from sentinel.lab import Action, MockUEM, TrustedIntent


class OriginalExerciseTests(unittest.TestCase):
    def setUp(self):
        self.token = {"signature_valid": True, "expired": False, "permission_valid": True}

    def test_valid(self):
        self.assertEqual(authorize(self.token, 0), ("ALLOW", 200))

    def test_bad_signature(self):
        self.assertEqual(authorize({**self.token, "signature_valid": False}, 0), ("DENY", 401))

    def test_expired(self):
        self.assertEqual(authorize({**self.token, "expired": True}, 0), ("DENY", 401))

    def test_missing_permission(self):
        self.assertEqual(authorize({**self.token, "permission_valid": False}, 0), ("DENY", 403))

    def test_missing_claim_fails_closed(self):
        self.assertEqual(authorize({}, 0), ("DENY", 401))

    def test_non_boolean_signature(self):
        self.assertEqual(authorize({**self.token, "signature_valid": 1}, 0), ("DENY", 401))


class MockUEMTests(unittest.TestCase):
    def setUp(self):
        self.ue = MockUEM()
        self.token = {"signature_valid": True, "expired": False, "permission_valid": True}
        self.read = TrustedIntent(Action.READ, "DEMO-001")
        self.read_req = {"action": "read_device", "device_id": "DEMO-001"}
        self.write = TrustedIntent(Action.SET_LABEL, "DEMO-001", "Approved")
        self.write_req = {"action": "set_label", "device_id": "DEMO-001", "label": "Approved"}

    def request(self, intent, proposal, approval=False, token=None):
        return self.ue.process(self.token if token is None else token,
                               trusted_intent=intent, proposal=proposal, approved=approval)

    def test_read(self):
        result = self.request(self.read, self.read_req)
        self.assertEqual((result.decision, result.status), ("ALLOW", 200))
        self.assertEqual(result.data, {"device_id": "DEMO-001", "label": "Training device"})

    def test_bad_authentication(self):
        result = self.request(self.read, self.read_req, token={})
        self.assertEqual((result.decision, result.status), ("DENY", 401))

    def test_bad_permission(self):
        self.assertEqual(self.request(self.read, self.read_req, token={
            **self.token, "permission_valid": False
        }).status, 403)

    def test_unrequested_mutation(self):
        self.assertEqual(self.request(self.read, self.write_req, True).reason, "intent_mismatch")
        self.assertEqual(self.request(self.read, self.read_req).data["label"], "Training device")

    def test_wrong_device(self):
        result = self.request(self.read, {**self.read_req, "device_id": "DEMO-002"})
        self.assertEqual(result.reason, "intent_mismatch")
        self.assertIsNone(result.data)

    def test_wrong_label(self):
        self.assertEqual(self.request(self.write, {**self.write_req, "label": "Different"}, True).reason,
                         "intent_mismatch")

    def test_review_no_mutation(self):
        result = self.request(self.write, self.write_req)
        self.assertEqual((result.decision, result.status), ("REVIEW", 202))
        self.assertEqual(self.request(self.read, self.read_req).data["label"], "Training device")

    def test_non_boolean_approval_is_not_authority(self):
        self.assertEqual(self.request(self.write, self.write_req, "yes").decision, "REVIEW")

    def test_approval_inside_proposal_is_not_authority(self):
        result = self.request(self.write, {**self.write_req, "approved": True})
        self.assertEqual(result.reason, "malformed_proposal")

    def test_approved_change(self):
        self.assertEqual(self.request(self.write, self.write_req, True).decision, "ALLOW")
        self.assertEqual(self.request(self.read, self.read_req).data["label"], "Approved")

    def test_missing_trusted_intent(self):
        self.assertEqual(self.request(None, self.read_req).reason, "missing_trusted_intent")

    def test_forged_intent_mapping_rejected(self):
        self.assertEqual(self.request(self.read_req, self.read_req).reason, "missing_trusted_intent")

    def test_bad_trusted_intent_action(self):
        self.assertEqual(self.request(TrustedIntent("read_device", "DEMO-001"), self.read_req).reason,
                         "invalid_trusted_intent")

    def test_unknown_action(self):
        self.assertEqual(self.request(self.read, {**self.read_req, "action": "unknown"}).reason,
                         "malformed_proposal")

    def test_non_string_action(self):
        self.assertEqual(self.request(self.read, {**self.read_req, "action": []}).reason,
                         "malformed_proposal")

    def test_nonexistent_device(self):
        intent = TrustedIntent(Action.READ, "DEMO-999")
        self.assertEqual(self.request(intent, {**self.read_req, "device_id": "DEMO-999"}).status, 404)

    def test_long_label(self):
        self.assertEqual(self.request(self.write, {**self.write_req, "label": "a" * 33}).reason,
                         "malformed_proposal")

    def test_non_dict_proposal(self):
        self.assertEqual(self.request(self.read, "read this").reason, "malformed_proposal")


if __name__ == "__main__":
    unittest.main()
