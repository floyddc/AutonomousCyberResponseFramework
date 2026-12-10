import json
import logging
import os
import time
import uuid
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import OpenerDirector, ProxyHandler, Request, build_opener
from firewall import FirewallError, block_ip

logger = logging.getLogger("containment_agent")
POLL_INTERVAL_SECONDS = 2.0
REQUEST_TIMEOUT_SECONDS = 20.0


class FrameworkClientError(RuntimeError):
    pass


def _failed_result(action: str, target: Optional[str], error: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "status": "error",
        "outcome": "failed",
        "action": action,
        "error": error,
    }
    if target is not None:
        result["target"] = target
    return result


def execute_action(action: Any) -> Dict[str, Any]:
    if not isinstance(action, dict):
        return _failed_result("unknown", None, "Action must be an object")

    action_name = action.get("action")
    target = action.get("target")
    if action.get("requires_human_approval") is not False:
        return _failed_result(str(action_name), target, "Human approval is required")
    if action_name != "block_ip":
        return _failed_result(str(action_name), target, "Unsupported action")
    if not isinstance(target, str) or not target.strip():
        return _failed_result("block_ip", None, "block_ip requires a target")

    try:
        return block_ip(target)
    except (ValueError, FirewallError) as exc:
        logger.warning("Containment action was not executed: %s", exc)
        return _failed_result("block_ip", target, str(exc))


class ContainmentAgent:
    def __init__(
        self,
        framework_url: Optional[str] = None,
        credential_file: Optional[str] = None,
        *,
        opener: Optional[OpenerDirector] = None,
    ):
        framework_url = framework_url or os.environ.get("FRAMEWORK_URL", "")
        parsed_url = urlsplit(framework_url)
        if (
            parsed_url.scheme not in {"http", "https"}
            or not parsed_url.netloc
            or parsed_url.username is not None
            or parsed_url.password is not None
            or parsed_url.path not in {"", "/"}
            or parsed_url.query
            or parsed_url.fragment
        ):
            raise ValueError("FRAMEWORK_URL must be an HTTP(S) base URL without credentials or path")
        self.framework_url = framework_url.rstrip("/")

        credential_path = Path(
            credential_file
            or os.environ.get(
                "AGENT_CREDENTIAL_FILE",
                "/etc/containment-agent.credential",
            )
        )
        try:
            self.credential = credential_path.read_text(encoding="ascii").strip()
        except OSError as exc:
            raise RuntimeError("Unable to read containment-agent credential") from exc
        if not self.credential:
            raise RuntimeError("Containment-agent credential is empty")

        self.opener = opener or build_opener(ProxyHandler({}))

    def _request(
        self,
        method: str,
        path: str,
        payload: Optional[Dict[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        body = (
            json.dumps(payload, ensure_ascii=False).encode("utf-8")
            if payload is not None
            else None
        )
        headers = {
            "Authorization": "Bearer " + self.credential,
            "Accept": "application/json",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = Request(
            f"{self.framework_url}{path}",
            data=body,
            headers=headers,
            method=method,
        )
        try:
            with self.opener.open(
                request,
                timeout=REQUEST_TIMEOUT_SECONDS,
            ) as response:
                if response.status == 204:
                    return None
                response_body = response.read()
        except HTTPError as exc:
            raise FrameworkClientError(
                f"Framework returned HTTP {exc.code}"
            ) from exc
        except (URLError, TimeoutError, OSError) as exc:
            raise FrameworkClientError("Unable to reach the framework API") from exc

        if not response_body:
            return None
        try:
            result = json.loads(response_body)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise FrameworkClientError("Framework returned invalid JSON") from exc
        if not isinstance(result, dict):
            raise FrameworkClientError("Framework returned a non-object response")
        return result

    def poll_once(self) -> bool:
        command = self._request("GET", "/agent/v1/commands/next")
        if command is None:
            return False

        command_id = command.get("command_id")
        try:
            canonical_command_id = str(uuid.UUID(command_id))
        except (AttributeError, TypeError, ValueError) as exc:
            raise FrameworkClientError("Framework returned an invalid command ID") from exc
        if canonical_command_id != command_id.lower():
            raise FrameworkClientError("Framework returned a non-canonical command ID")

        result = execute_action(command.get("action"))
        self._request(
            "POST",
            f"/agent/v1/commands/{command_id}/result",
            {"result": result},
        )
        logger.info(
            "Completed command %s with outcome=%s",
            command_id,
            result.get("outcome"),
        )
        return True

    def run_forever(self) -> None:
        retry_delay = 1.0
        while True:
            try:
                received_command = self.poll_once()
            except FrameworkClientError:
                logger.exception(
                    "Containment-agent polling failed; retrying in %.1f seconds",
                    retry_delay,
                )
                time.sleep(retry_delay)
                retry_delay = min(retry_delay * 2, 30.0)
                continue

            retry_delay = 1.0
            if not received_command:
                time.sleep(POLL_INTERVAL_SECONDS)


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    ContainmentAgent().run_forever()


if __name__ == "__main__":
    main()
