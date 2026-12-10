import importlib.util
import unittest
from pathlib import Path
from unittest.mock import Mock, call, patch

path = Path(__file__).resolve().parents[1] / "scripts" / "experiments.py"
spec = importlib.util.spec_from_file_location("experiments", path)
experiments = importlib.util.module_from_spec(spec)
spec.loader.exec_module(experiments)


class ExperimentHarnessTests(unittest.TestCase):
    def test_stopped_containers_are_restored_on_failure(self):
        with patch.object(experiments, "command") as command:
            with self.assertRaisesRegex(ValueError, "failure"):
                with experiments.stopped(["one", "two"]):
                    raise ValueError("failure")
        self.assertEqual(command.call_args_list, [
            call("docker", "stop", "-t", "0", "one"),
            call("docker", "stop", "-t", "0", "two"),
            call("docker", "start", "one"),
            call("docker", "start", "two"),
        ])

    def test_partially_stopped_group_is_restored(self):
        command = Mock(side_effect=["one", RuntimeError("stop failed"), "one"])
        with patch.object(experiments, "command", command):
            with self.assertRaisesRegex(RuntimeError, "stop failed"):
                with experiments.stopped(["one", "two"]):
                    self.fail("body must not execute")
        self.assertEqual(command.call_args_list[-1], call("docker", "start", "one"))

    def test_failure_does_not_count_as_completed(self):
        state = {"inbox": {"status": "failed", "last_error": "invalid"}, "incident": {}}
        with patch.object(experiments, "probe", return_value=state):
            with self.assertRaisesRegex(ValueError, "invalid"):
                experiments.completed({"incident_id": 1, "event_id": "id"})

    def test_wrong_incident_outcome_does_not_count_as_completed(self):
        state = {"inbox": {"status": "processed"}, "incident": {"status": "failed"}}
        with patch.object(experiments, "probe", return_value=state):
            with self.assertRaisesRegex(ValueError, "Unexpected incident"):
                experiments.completed({"incident_id": 1, "event_id": "id"})


if __name__ == "__main__":
    unittest.main()
