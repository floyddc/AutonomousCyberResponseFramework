import logging
import signal
import threading
import config
from api import create_server
from knowledge.registry import IncidentRegistry


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    server = create_server(IncidentRegistry(), host=config.API_HOST, port=config.API_PORT)

    def shutdown(signum, frame) -> None:
        logging.info("Received signal %s; stopping API", signum)
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    logging.info("Alert API listening on %s:%s", config.API_HOST, config.API_PORT)
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
