import logging
import time
import requests
import config


def main() -> None:
    logging.basicConfig(level=logging.INFO)
    if not config.WARMUP_ON:
        logging.info("Pipeline warm-up disabled")
        return

    start = time.perf_counter()
    with open(
        "/app/knowledge/raw_data/edr_alerts/warmup_alert.json",
        "r",
        encoding="utf-8",
    ) as alert_file:
        response = requests.post(
            "http://api:8000/alerts",
            headers={"Content-Type": "application/json"},
            data=alert_file.read(),
            timeout=10,
        )
    response.raise_for_status()
    incident_id = response.json()["incident_id"]
    deadline = time.monotonic() + 500
    while time.monotonic() < deadline:
        response = requests.get(f"http://api:8000/incidents/{incident_id}", timeout=5)
        response.raise_for_status()
        status = response.json()["status"]
        if status == "failed":
            raise RuntimeError(f"Warm-up incident {incident_id} entered failed state")
        if status in {"validated", "awaiting_human_approval", "responded", "closed"}:
            logging.info(
                "Pipeline warm-up complete: %.2f ms incident=%s status=%s",
                (time.perf_counter() - start) * 1000,
                incident_id,
                status,
            )
            return
        time.sleep(10)
    raise TimeoutError(f"Warm-up incident {incident_id} did not finish within 500 seconds")


if __name__ == "__main__":
    main()
