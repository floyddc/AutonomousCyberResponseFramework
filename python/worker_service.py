import argparse
import logging
import signal
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import import_module


WORKERS = {
    "retrieve": ("MAPE.workers.retrieve_worker", "RetrieveWorker"),
    "triage": ("MAPE.workers.triage_worker", "TriageWorker"),
    "planner": ("MAPE.workers.action_planner_worker", "ActionPlannerWorker"),
    "validation": ("MAPE.workers.validation_worker", "ValidationWorker"),
    "response": ("MAPE.workers.response_worker", "ResponseWorker"),
}


def create_health_server(worker, host: str = "0.0.0.0", port: int = 8001) -> ThreadingHTTPServer:
    class HealthHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path != "/health":
                self.send_error(404)
                return
            self.send_response(200 if worker.is_ready else 503)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format, *args) -> None:
            pass

    return ThreadingHTTPServer((host, port), HealthHandler)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("worker", choices=WORKERS)
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    module, name = WORKERS[args.worker]
    worker = getattr(import_module(module), name)()
    stop_event = threading.Event()

    def shutdown(signum, frame) -> None:
        logging.info("Received signal %s; stopping %s worker", signum, args.worker)
        stop_event.set()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)

    server = create_health_server(worker)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    try:
        worker.start()
        server_thread.start()
        while not stop_event.wait(1):
            if not worker.processing_alive:
                raise RuntimeError(f"{args.worker} worker processing thread stopped")
    finally:
        if server_thread.is_alive():
            server.shutdown()
            server_thread.join()
        server.server_close()
        worker.stop()


if __name__ == "__main__":
    main()
