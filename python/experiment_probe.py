import argparse
import json
import time
import uuid
from MQTT.client import MQTTClient
from MQTT.events import Event
from MQTT.topics import ACTION_PROPOSED
from knowledge.registry import IncidentRegistry
from postgres.db import cursor, transaction
import config


def create_incident():
    with transaction(config.POSTGRES_OPERATIONAL_DB) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO incidents (source, customer_id, external_id, raw_payload) "
                "VALUES ('experiment', 1, %s, '{}'::jsonb) RETURNING id",
                (str(uuid.uuid4()),),
            )
            return cur.fetchone()[0]


def payload():
    return {
        "action_plan": {
            "summary": "Synthetic experiment requiring human approval",
            "actions": [{"action": "notify_analyst", "justification": "Experiment"}],
        },
        "severity": "high",
        "confidence": 0.99,
    }


def make_event(incident_id):
    return Event.create(
        event_type=ACTION_PROPOSED,
        incident_id=incident_id,
        producer="experiment",
        payload=payload(),
    )


def publish(event):
    client = MQTTClient()
    try:
        client.connect()
        client.publish(ACTION_PROPOSED, event.to_dict(), qos=1)
    finally:
        client.disconnect()


def snapshot(incident_id, event_id):
    with cursor(config.POSTGRES_OPERATIONAL_DB) as cur:
        cur.execute(
            "SELECT status, attempts, last_error FROM event_inbox WHERE event_id=%s",
            (event_id,),
        )
        inbox = cur.fetchone()
        cur.execute("SELECT status FROM incidents WHERE id=%s", (incident_id,))
        incident = cur.fetchone()
        cur.execute(
            "SELECT published_at IS NOT NULL AS published FROM event_outbox WHERE event_id=%s",
            (event_id,),
        )
        outbox = cur.fetchone()
        cur.execute(
            "SELECT count(*) AS count FROM audit_log "
            "WHERE incident_id=%s AND agent='validation-worker' "
            "AND action='phase_transition'",
            (incident_id,),
        )
        transitions = cur.fetchone()["count"]
    return {"incident": incident, "inbox": inbox, "outbox": outbox, "transitions": transitions}


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("inject")
    sub.add_parser("create")
    inject_existing = sub.add_parser("inject-existing")
    inject_existing.add_argument("incident_id", type=int)
    hold = sub.add_parser("hold")
    hold.add_argument("incident_id", type=int)
    sub.add_parser("outbox")
    replay = sub.add_parser("replay")
    replay.add_argument("incident_id", type=int)
    replay.add_argument("event_id")
    batch = sub.add_parser("batch")
    batch.add_argument("count", type=int)
    stats = sub.add_parser("stats")
    stats.add_argument("event_ids", nargs="+")
    inspect = sub.add_parser("inspect")
    inspect.add_argument("incident_id", type=int)
    inspect.add_argument("event_id")
    sub.add_parser("db-write")
    read = sub.add_parser("db-read")
    read.add_argument("incident_id", type=int)
    args = parser.parse_args()

    if args.command == "hold":
        with transaction(config.POSTGRES_OPERATIONAL_DB) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT id FROM incidents WHERE id=%s FOR NO KEY UPDATE", (args.incident_id,))
                if cur.fetchone() is None:
                    raise ValueError("Incident does not exist")
                print("READY", flush=True)
                input()
        return
    if args.command == "batch":
        if args.count < 1:
            raise ValueError("count must be positive")
        client = MQTTClient()
        events = []
        try:
            client.connect()
            for _ in range(args.count):
                event = make_event(create_incident())
                client.publish(ACTION_PROPOSED, event.to_dict(), qos=1)
                events.append({"incident_id": event.incident_id, "event_id": event.event_id})
        finally:
            client.disconnect()
        result = {"events": events}
    elif args.command == "stats":
        with cursor(config.POSTGRES_OPERATIONAL_DB) as cur:
            cur.execute(
                "SELECT event_id::text, status, attempts, last_error, "
                "EXTRACT(EPOCH FROM (processed_at - received_at)) AS seconds "
                "FROM event_inbox WHERE event_id = ANY(%s::uuid[])",
                (args.event_ids,),
            )
            result = {"events": cur.fetchall()}
    elif args.command == "create":
        result = {"incident_id": create_incident()}
    elif args.command == "db-read":
        with cursor(config.POSTGRES_OPERATIONAL_DB) as cur:
            cur.execute("SELECT source FROM incidents WHERE id=%s", (args.incident_id,))
            row = cur.fetchone()
        if not row or row["source"] != "experiment":
            raise RuntimeError(f"Committed experiment incident {args.incident_id} is missing")
        result = {"incident_id": args.incident_id, "preserved": True}
    elif args.command == "db-write":
        started = time.monotonic()
        incident_id = create_incident()
        with cursor(config.POSTGRES_OPERATIONAL_DB) as cur:
            cur.execute("SELECT source FROM incidents WHERE id=%s", (incident_id,))
            row = cur.fetchone()
        if not row or row["source"] != "experiment":
            raise RuntimeError("Database write/read verification failed")
        result = {"incident_id": incident_id, "seconds": time.monotonic() - started}
    elif args.command in {"inject", "inject-existing", "outbox"}:
        incident_id = args.incident_id if args.command == "inject-existing" else create_incident()
        if args.command in {"inject", "inject-existing"}:
            event = make_event(incident_id)
            publish(event)
            event_id = event.event_id
        else:
            key = f"experiment:{uuid.uuid4()}"
            IncidentRegistry().transition(
                incident_id,
                status="action_proposed",
                producer="experiment",
                payload=payload(),
                idempotency_key=key,
            )
            event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, key))
        result = {"incident_id": incident_id, "event_id": event_id}
    elif args.command == "replay":
        event = make_event(args.incident_id)
        event.event_id = str(uuid.UUID(args.event_id))
        publish(event)
        result = {"event_id": event.event_id}
    else:
        result = snapshot(args.incident_id, args.event_id)
    print(json.dumps(result, default=str))


if __name__ == "__main__":
    main()
