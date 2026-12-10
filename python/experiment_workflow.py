import contextlib
import json
import threading
import unittest
from unittest.mock import Mock, patch
from urllib.request import Request, urlopen

from api import create_server
from MAPE.response_layer import ResponseLayer
from MAPE.validation_agent import ValidationAgent
from MAPE.workers.action_planner_worker import ActionPlannerWorker
from MAPE.workers.response_worker import ResponseWorker
from MAPE.workers.retrieve_worker import RetrieveWorker
from MAPE.workers.triage_worker import TriageWorker
from MAPE.workers.validation_worker import ValidationWorker
from MQTT.events import Event
from MQTT import topics


class SimulatedWorkflow(unittest.TestCase):
    def assert_response_failure(self, executor):
        registry = Mock()
        action = {"action": "block_ip", "target": "198.51.100.42"}
        event = Event.create(
            event_type=topics.ACTION_VALIDATED, incident_id=1,
            producer="experiment", payload={"approved_actions": [action]},
        )
        layer = ResponseLayer(registry=registry, executor=executor)
        with patch(
            "MAPE.response_layer.logging_agent.track",
            side_effect=lambda *args, **kwargs: contextlib.nullcontext(),
        ):
            ResponseWorker(registry=registry, response_layer=layer).handle_event(event)
        executor.execute.assert_called_once_with(1, action)
        self.assertEqual(registry.transition.call_args.kwargs["status"], "failed")

    def test_executor_timeout_is_failed(self):
        executor = Mock()
        executor.execute.side_effect = TimeoutError("Simulated endpoint timeout")
        self.assert_response_failure(executor)

    def test_unconfirmed_result_is_failed(self):
        executor = Mock()
        executor.execute.return_value = {"status": "pending", "outcome": "unknown"}
        self.assert_response_failure(executor)

    def test_alert_to_simulated_containment(self):
        registry = Mock()
        registry.create_incident.return_value = 1
        registry.get_incident.return_value = {
            "source": "experiment",
            "raw_payload": {"ip": "198.51.100.42"},
        }
        registry.transition.return_value = "correlation"
        executor = Mock()
        executor.execute.return_value = {"status": "ok", "outcome": "executed"}
        server = create_server(registry, host="127.0.0.1", port=0)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            data = json.dumps({
                "_source": "experiment", "alert_customer_id": 1,
                "ip": "198.51.100.42",
            }).encode()
            request = Request(
                f"http://127.0.0.1:{server.server_port}/alerts",
                data=data, headers={"Content-Type": "application/json"},
            )
            with urlopen(request, timeout=5) as response:
                self.assertEqual(response.status, 202)
                incident_id = json.load(response)["incident_id"]
        finally:
            server.shutdown()
            thread.join()
            server.server_close()
        self.assertEqual(incident_id, 1)

        retrieval = Mock()
        retrieval.retrieve.return_value = {"context": "synthetic context"}
        triage = Mock()
        triage.triage.return_value = {"severity": "low", "confidence": 0.99}
        planner = Mock()
        planner.propose_action_plan.return_value = {
            "summary": "Simulated action",
            "actions": [{
                "action": "block_ip", "target": "198.51.100.42",
                "justification": "Synthetic evidence",
            }],
        }
        event = Event.create(
            event_type=topics.INCIDENT_CREATED, incident_id=incident_id,
            producer="experiment", payload={},
        )
        with patch(
            "MAPE.validation_agent.logging_agent.track",
            side_effect=lambda *args, **kwargs: contextlib.nullcontext(),
        ), patch(
            "MAPE.response_layer.logging_agent.track",
            side_effect=lambda *args, **kwargs: contextlib.nullcontext(),
        ):
            workers = [
                (RetrieveWorker(registry=registry, retrieve_agent=retrieval), topics.INCIDENT_RETRIEVED),
                (TriageWorker(registry=registry, triage_agent=triage), topics.INCIDENT_TRIAGED),
                (ActionPlannerWorker(registry=registry, action_planner_agent=planner), topics.ACTION_PROPOSED),
                (ValidationWorker(registry=registry, validation_agent=ValidationAgent(registry)), topics.ACTION_VALIDATED),
            ]
            for worker, next_topic in workers:
                worker.handle_event(event)
                transition = registry.transition.call_args.kwargs
                event = Event.create(
                    event_type=next_topic, incident_id=incident_id,
                    producer="experiment", payload=transition["payload"],
                )
            self.assertEqual(registry.transition.call_args.kwargs["status"], "validated")
            response_layer = ResponseLayer(registry=registry, executor=executor)
            ResponseWorker(registry=registry, response_layer=response_layer).handle_event(event)
        executor.execute.assert_called_once()
        self.assertEqual(registry.transition.call_args.kwargs["status"], "responded")


if __name__ == "__main__":
    unittest.main(verbosity=2)
