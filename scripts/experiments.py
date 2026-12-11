#!/usr/bin/env python3
import argparse
import json
import re
import statistics
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose"]


def command(*args, timeout=60, include_stderr=False):
    result = subprocess.run(
        args, cwd=ROOT, text=True, capture_output=True, timeout=timeout, check=False
    )
    if result.returncode:
        raise RuntimeError(f"Command failed: {' '.join(args)}\n{result.stderr.strip()}")
    return (result.stdout + result.stderr if include_stderr else result.stdout).strip()


def containers(service):
    output = command(*COMPOSE, "ps", "--status", "running", "-q", service)
    return output.splitlines() if output else []


def probe(*args):
    output = command(
        *COMPOSE, "exec", "-T", "api", "python", "/app/experiment_probe.py",
        *map(str, args), timeout=120,
    )
    return json.loads(output.splitlines()[-1])


def eventually(description, func, timeout=180, interval=1):
    started = time.monotonic()
    last_error = None
    while time.monotonic() - started < timeout:
        try:
            result = func()
            if result:
                return result, time.monotonic() - started
        except (RuntimeError, TimeoutError, subprocess.TimeoutExpired, URLError) as exc:
            last_error = str(exc)
        time.sleep(interval)
    raise TimeoutError(f"{description} timed out after {timeout}s; last error: {last_error}")


@contextmanager
def stopped(container_ids):
    stopped_ids = []
    try:
        for container_id in container_ids:
            command("docker", "stop", "-t", "0", container_id)
            stopped_ids.append(container_id)
        yield
    finally:
        failures = []
        for container_id in stopped_ids:
            try:
                command("docker", "start", container_id)
            except (RuntimeError, subprocess.TimeoutExpired) as exc:
                failures.append(f"{container_id}: {exc}")
        if failures:
            raise RuntimeError("Could not restore containers: " + "; ".join(failures))


def replicas(service, minimum=2):
    ids = containers(service)
    if len(ids) < minimum:
        raise RuntimeError(f"{service}: need at least {minimum} running replicas, found {len(ids)}")
    return ids


def completed(event):
    state = probe("inspect", event["incident_id"], event["event_id"])
    inbox = state["inbox"]
    if inbox and inbox["status"] == "failed":
        raise ValueError(f"Event failed: {inbox['last_error']}")
    if inbox and inbox["status"] == "processed":
        if state["incident"]["status"] != "awaiting_human_approval":
            raise ValueError(f"Unexpected incident outcome: {state}")
        return state
    return None


def wait_completed(event, timeout):
    return eventually("event processing", lambda: completed(event), timeout=timeout)


def worker(args):
    ids = replicas("validation-worker")
    with stopped(ids[:1]):
        event = probe("inject")
        state, elapsed = wait_completed(event, args.timeout)
        print(json.dumps({"event": event, "recovery_seconds": elapsed, "state": state}))


def inflight(args):
    ids = replicas("validation-worker")
    if not containers("recovery"):
        raise RuntimeError("Recovery daemon must be running")
    incident_id = probe("create")["incident_id"]
    lock = subprocess.Popen(
        COMPOSE + ["exec", "-T", "api", "python", "/app/experiment_probe.py", "hold", str(incident_id)],
        cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    ready = threading.Event()
    lines = []

    def read_ready():
        lines.append(lock.stdout.readline())
        ready.set()

    threading.Thread(target=read_ready, daemon=True).start()
    try:
        if not ready.wait(30) or lines != ["READY\n"]:
            raise RuntimeError("Could not lock experiment incident")
        with stopped(ids[1:]):
            event = probe("inject-existing", incident_id)

            def processing():
                state = probe("inspect", incident_id, event["event_id"])
                return state if state["inbox"] and state["inbox"]["status"] == "processing" else None

            eventually("worker claim", processing, timeout=args.timeout)
            with stopped(ids[:1]):
                command("docker", "start", ids[1])
                lock.stdin.write("\n")
                lock.stdin.flush()
                lock.wait(timeout=30)
                if lock.returncode:
                    raise RuntimeError("Failed to release incident lock")
                state, elapsed = wait_completed(event, args.timeout)
                if state["inbox"]["attempts"] < 2:
                    raise ValueError(f"Event was not retried after interruption: {state}")
                print(json.dumps({"event": event, "recovery_seconds": elapsed, "state": state}))
    finally:
        if lock.poll() is None:
            lock.terminate()
            try:
                lock.wait(timeout=5)
            except subprocess.TimeoutExpired:
                lock.kill()
                lock.wait()


def api(args):
    ids = replicas("api")
    url = args.api_url.rstrip("/") + "/health"

    def healthy():
        with urlopen(url, timeout=3) as response:
            return response.status == 200 and json.load(response)["status"] == "ok"

    try:
        baseline_healthy = healthy()
    except (TimeoutError, URLError) as exc:
        raise RuntimeError(f"Baseline API health check failed for {url}: {exc}") from exc
    if not baseline_healthy:
        raise RuntimeError(f"Baseline API health check failed for {url}")
    with stopped(ids[:1]):
        _, elapsed = eventually("load balancer health", healthy, timeout=args.timeout)
        for _ in range(5):
            if not healthy():
                raise RuntimeError("API became unavailable after failover")
        print(json.dumps({"availability_restored_seconds": elapsed, "successful_requests": 5}))


def patroni_members():
    available = [name for name in ("postgres-1", "postgres-2", "postgres-3") if containers(name)]
    if not available:
        raise RuntimeError("No Patroni node available")
    output = command(
        *COMPOSE, "exec", "-T", available[0], "patronictl", "-c",
        "/tmp/patroni.yml", "list", "-f", "json",
    )
    return json.loads(output)


def postgres(args):
    members = patroni_members()
    leader = [row["Member"] for row in members if row["Role"].lower() in {"leader", "primary"}]
    if len(leader) != 1 or len(members) < 3 or any(
        row["State"].lower() not in {"running", "streaming"} for row in members
    ):
        raise RuntimeError(f"Expected one leader and three healthy members: {members}")
    baseline = probe("db-write")
    container_id = replicas(leader[0], minimum=1)[0]
    started = time.monotonic()
    with stopped([container_id]):
        def promoted():
            return next(
                (r["Member"] for r in patroni_members()
                 if r["Member"] != leader[0] and r["Role"].lower() in {"leader", "primary"}),
                None,
            )
        new_leader, election = eventually("Patroni promotion", promoted, timeout=args.timeout)
        preserved, _ = eventually(
            "read pre-failover committed incident",
            lambda: probe("db-read", baseline["incident_id"]), timeout=args.timeout,
        )
        result, write_delay = eventually("database write", lambda: probe("db-write"), timeout=args.timeout)
        print(json.dumps({"old_leader": leader[0], "new_leader": new_leader,
                          "election_seconds": election, "write_available_seconds": time.monotonic() - started,
                          "pre_failover_read": preserved, "write_probe": result,
                          "write_wait_seconds": write_delay}))
    print("Original node restarted; verify that it rejoins as a replica.")


def etcd(args):
    for service in ("etcd-1", "etcd-2", "etcd-3"):
        replicas(service, minimum=1)
    command(
        *COMPOSE, "exec", "-T", "etcd-2", "etcdctl",
        "--endpoints=http://etcd-1:2379,http://etcd-2:2379,http://etcd-3:2379",
        "endpoint", "health",
    )
    with stopped([containers("etcd-1")[0]]):
        output = command(
            *COMPOSE, "exec", "-T", "etcd-2", "etcdctl",
            "--endpoints=http://etcd-2:2379,http://etcd-3:2379", "endpoint", "health",
        )
        result = probe("db-write")
        print(json.dumps({"etcd_health": output, "database_write": result}))


def broker(args):
    for service in ("emqx-1", "emqx-2", "emqx-3"):
        replicas(service, minimum=1)
    logs = command(*COMPOSE, "logs", "--no-color", "--tail", "500", "outbox-publisher")
    matches = re.findall(r"Connected to MQTT broker (emqx-[123]):1883", logs)
    if not matches:
        raise RuntimeError("Cannot determine publisher's current broker from logs")
    node = matches[-1]
    baseline = logs
    with stopped([containers(node)[0]]):
        def reconnected():
            output = command(*COMPOSE, "logs", "--no-color", "--tail", "500", "outbox-publisher")
            new = output[len(baseline):] if output.startswith(baseline) else output
            matches = re.findall(r"Connected to MQTT broker (emqx-[123]):1883", new)
            return next((name for name in reversed(matches) if name != node), None)

        target, elapsed = eventually("publisher MQTT reconnect", reconnected, timeout=args.timeout)
        event = probe("outbox")
        state, processed = wait_completed(event, args.timeout)
        if not state["outbox"] or not state["outbox"]["published"]:
            raise ValueError("Outbox publication not recorded")
        print(json.dumps({"stopped_broker": node, "new_broker": target,
                          "reconnect_seconds": elapsed, "processing_seconds": processed,
                          "event": event, "state": state}))


def outbox(args):
    publisher = replicas("outbox-publisher", minimum=1)[0]
    with stopped([publisher]):
        event = probe("outbox")
        state = probe("inspect", event["incident_id"], event["event_id"])
        if not state["outbox"] or state["outbox"]["published"]:
            raise ValueError(f"Expected unpublished outbox event: {state}")
    state, elapsed = wait_completed(event, args.timeout)
    if not state["outbox"]["published"]:
        raise ValueError("Outbox publication not recorded")
    print(json.dumps({"event": event, "processing_seconds": elapsed, "state": state}))


def duplicate(args):
    event = probe("inject")
    state, _ = wait_completed(event, args.timeout)
    if state["inbox"]["attempts"] != 1 or state["transitions"] != 1:
        raise ValueError(f"Unexpected initial processing count: {state}")
    probe("replay", event["incident_id"], event["event_id"])
    time.sleep(5)
    after = probe("inspect", event["incident_id"], event["event_id"])
    if after["inbox"]["attempts"] != state["inbox"]["attempts"] or after["transitions"] != state["transitions"]:
        raise ValueError(f"Duplicate triggered processing or transitions: before={state} after={after}")
    print(json.dumps({"event": event, "before": state, "after": after}))


def benchmark(args):
    replicas("validation-worker", minimum=1)
    start = time.monotonic()
    events = probe("batch", args.count)["events"]
    ids = [event["event_id"] for event in events]

    def all_processed():
        rows = probe("stats", *ids)["events"]
        failed = [row for row in rows if row["status"] == "failed"]
        if failed:
            raise ValueError(f"Failed events: {failed}")
        return rows if len(rows) == len(ids) and all(row["status"] == "processed" for row in rows) else None

    rows, _ = eventually("benchmark completion", all_processed, timeout=args.timeout, interval=2)
    elapsed = time.monotonic() - start
    latencies = sorted(float(row["seconds"]) for row in rows)
    p95 = latencies[max(0, (95 * len(latencies) + 99) // 100 - 1)]
    print(json.dumps({"events": len(events), "validation_workers": len(containers("validation-worker")),
                      "elapsed_seconds": elapsed, "events_per_second": len(events) / elapsed,
                      "inbox_to_processed_mean_seconds": statistics.mean(latencies),
                      "inbox_to_processed_p95_seconds": p95,
                      "max_attempts": max(row["attempts"] for row in rows)}))


def security(args):
    print(command(*COMPOSE, "exec", "-T", "api", "python", "/app/experiment_security.py",
                  timeout=120, include_stderr=True))


def end_to_end(args):
    print(command(*COMPOSE, "exec", "-T", "api", "python", "/app/experiment_workflow.py",
                  timeout=120, include_stderr=True))


EXPERIMENTS = {
    "worker": worker, "inflight": inflight, "api": api, "postgres": postgres,
    "etcd": etcd, "broker": broker, "outbox": outbox, "duplicate": duplicate,
    "benchmark": benchmark, "security": security, "end-to-end": end_to_end,
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("experiment", choices=EXPERIMENTS)
    parser.add_argument("--timeout", type=int, default=240)
    parser.add_argument("--count", type=int, default=10)
    parser.add_argument("--api-url", help="API balancer base URL, e.g. http://<FRAMEWORK_TS_IP>:8000")
    parser.add_argument("--confirm-test-environment", action="store_true")
    args = parser.parse_args()
    if args.timeout <= 0 or not 1 <= args.count <= 100:
        parser.error("--timeout must be positive and --count must be between 1 and 100")
    if not args.confirm_test_environment:
        parser.error("Pass --confirm-test-environment only on a dedicated test deployment")
    if args.experiment == "api" and not args.api_url:
        parser.error("api requires --api-url (use the address where the API balancer is exposed)")
    try:
        EXPERIMENTS[args.experiment](args)
    except (RuntimeError, ValueError, TimeoutError, subprocess.TimeoutExpired, URLError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"PASS: {args.experiment}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
