import contextlib
import unittest
from unittest.mock import Mock, patch
from MAPE.validation_agent import ValidationAgent


class SecurityExperiment(unittest.TestCase):
    def setUp(self):
        self.registry = Mock()
        self.agent = ValidationAgent(registry=self.registry)
        self.incident = {"raw_payload": {"ip": "198.51.100.42"}}
        self.track = patch(
            "MAPE.validation_agent.logging_agent.track",
            side_effect=lambda *args, **kwargs: contextlib.nullcontext(),
        )
        self.track.start()
        self.addCleanup(self.track.stop)

    def validate(self, action, severity="low", confidence=0.99):
        return self.agent.validate(
            1, {"summary": "Experiment", "actions": [action]},
            severity, confidence, self.incident,
        )

    def test_valid_action(self):
        valid, result = self.validate(
            {"action": "block_ip", "target": "198.51.100.42", "justification": "test"}
        )
        self.assertTrue(valid, result)
        self.assertFalse(result["requires_human_approval"])

    def test_unknown_action_is_rejected(self):
        valid, _ = self.validate({"action": "not_in_catalog", "justification": "test"})
        self.assertFalse(valid)

    def test_missing_evidence_is_rejected(self):
        valid, _ = self.validate(
            {"action": "block_ip", "target": "198.51.100.43", "justification": "test"}
        )
        self.assertFalse(valid)

    def test_high_severity_requires_approval(self):
        valid, result = self.validate(
            {"action": "block_ip", "target": "198.51.100.42", "justification": "test"},
            severity="high",
        )
        self.assertTrue(valid, result)
        self.assertTrue(result["requires_human_approval"])

if __name__ == "__main__":
    unittest.main(verbosity=2)
