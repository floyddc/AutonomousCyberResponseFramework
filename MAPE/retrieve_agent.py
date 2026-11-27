import json
import logging
import re
import time
from typing import Any, Dict, Optional
import argparse
import config
import logging as _logging
from RAG.context_builder import build_context
from knowledge.registry import IncidentRegistry
from .logging_agent import logging_agent

logger = logging.getLogger(__name__)


class RetrieveAgent:

    def __init__(
        self,
        k_cases: int = config.RETRIEVE_K_CASES,
        k_kb: int = config.RETRIEVE_K_KB,
        registry: IncidentRegistry = None,
    ):
        self.k_cases = k_cases
        self.k_kb = k_kb
        self.logger = logger
        self.registry = registry or IncidentRegistry()

    @staticmethod
    def _abstract_file_name(match: re.Match) -> str:
        name = match.group(0)
        if name.rsplit(".", 1)[0].casefold() in config._KNOWN_BINARIES:
            return name
        return config._FILE_TYPES[match.group("ext").lower()]

    @staticmethod
    def _summarize_diagnostics(diagnostics: Dict[str, Any]) -> Dict[str, Any]:
        summary = {}
        for kind, data in diagnostics.items():
            if not isinstance(data, dict):
                summary[kind] = data
                continue
            summary[kind] = {
                **{k: v for k, v in data.items() if k != "candidates"},
                "candidates": [
                    {k: v for k, v in c.items() if k != "text"} for c in data.get("candidates", [])
                ],
            }
        return summary

    def _incident_to_query(self, incident: Any, semantic: bool = False) -> str:

        if isinstance(incident, str): return incident

        if not isinstance(incident, dict): return str(incident)

        parts = []
        seen = set()

        def add(label: str, value: Any, limit: int = 240) -> None:
            if isinstance(value, (dict, list)) or value is None:
                return
            if semantic and label.casefold() in config._NON_SEMANTIC_LABELS:
                return
            text = " ".join(str(value).split()).rstrip(".,;")
            if not text:
                return
            if semantic and label.casefold() in {"alert_title", "title", "alert_description"}:
                signal_terms = {
                    token.casefold()
                    for token in re.findall(r"[A-Za-z][A-Za-z0-9.+_-]*", text)
                    if token.casefold() not in config._GENERIC_ALERT_TERMS
                }
                if len(signal_terms) < 2:
                    return
            text = text[:limit]
            entry = f"{label.casefold()}: {text}"
            if entry.casefold() not in seen:
                parts.append(entry)
                seen.add(entry.casefold())

        def visit(data: Any) -> None:
            if isinstance(data, dict):
                for key, value in data.items():
                    normalized_key = str(key).casefold()
                    if normalized_key in config._QUERY_FIELDS:
                        add(str(key), value)
                    elif normalized_key in config._IOC_COLLECTION_FIELDS and isinstance(value, list):
                        for item in value:
                            if isinstance(item, dict):
                                add("ioc", item.get("ioc_value", item.get("value")))
                                add("ioc_type", item.get("ioc_type", item.get("type")))
                                add("ioc_description", item.get("ioc_description", item.get("description")))
                                add("ioc_tags", item.get("ioc_tags", item.get("tags")))
                            else:
                                add("ioc", item)
                    elif normalized_key in config._LOG_FIELDS and isinstance(value, str):
                        if semantic:
                            add("log_message", config._LOG_LABEL_PATTERN.split(value, maxsplit=1)[0])
                        for match in config._LOG_VALUE_PATTERN.finditer(value):
                            add(match.group("label"), match.group("value"))
                        for pattern, label in (
                            (config._HASH_PATTERN, "hash"),
                            (config._IP_PATTERN, "ip"),
                            (config._URL_PATTERN, "url"),
                            (config._EMAIL_PATTERN, "email"),
                        ):
                            for match in pattern.findall(value):
                                add(label, match)
                    elif isinstance(value, (dict, list)):
                        visit(value)
            elif isinstance(data, list):
                for item in data:
                    if isinstance(item, (dict, list)):
                        visit(item)

        visit(incident)
        if semantic:
            if config._DOWNLOADS_PATH_PATTERN.search(json.dumps(incident, ensure_ascii=False, default=str)):
                add("origin", "downloaded by the user")
            parts = [config._FILE_NAME_PATTERN.sub(self._abstract_file_name, part) for part in parts]
        query = "\n".join(parts)
        return query[:1600] if query else json.dumps(incident, ensure_ascii=False, default=str)


    def retrieve(
        self,
        incident_or_query: Any,
        incident_id: int = None,
        customer_id: Optional[int] = None,
    ) -> Dict[str, Any]:

        q = self._incident_to_query(incident_or_query, semantic=True)
        if isinstance(incident_or_query, dict):
            incident_customer_id = incident_or_query.get("customer_id")
            if customer_id is not None and customer_id != incident_customer_id:
                raise ValueError("customer_id does not match the incident tenant")
            customer_id = incident_customer_id

        start = time.perf_counter()
        diagnostics: Dict[str, Any] = {}
        context = ""

        try:
            if isinstance(customer_id, bool) or not isinstance(customer_id, int) or customer_id <= 0:
                raise ValueError("customer_id must be a positive integer for tenant-scoped retrieval")
            context = build_context(
                q, customer_id=customer_id, k_cases=self.k_cases, k_kb=self.k_kb, diagnostics=diagnostics,
            )
            total_duration_ms = (time.perf_counter() - start) * 1000

            try:
                self.registry.log_action(
                    incident_id,
                    agent="retrieve_agent",
                    action="retrieved_context",
                    details={"query": q, "context_length": len(context) if context else 0},
                )
            except Exception:
                self.logger.exception("Failed to log retrieve_agent action to the incident registry")

            logging_agent.record(
                "retrieve_agent", "retrieve", status="success", duration_ms=total_duration_ms, incident_id=incident_id,
                details={
                    "result_count": diagnostics.get("result_count", 0),
                    "context_length": (len(context) if context else 0),
                    "diagnostics": self._summarize_diagnostics(diagnostics),
                },
            )
            return {"query": q, "context": context}
        
        except Exception as exc:
            total_duration_ms = (time.perf_counter() - start) * 1000
            self.logger.exception("Retrieve failed")
            
            logging_agent.record(
                            "retrieve_agent", "retrieve", status="error", duration_ms=total_duration_ms, incident_id=incident_id,
                            details={
                                "error": str(exc),
                                "diagnostics": self._summarize_diagnostics(diagnostics),
                            },
                        )
            return {"query": q, "error": str(exc)}


if __name__ == "__main__":

    _logging.basicConfig(level=_logging.INFO)
    for lib in ("httpx", "sentence_transformers", "transformers", "urllib3", "chromadb"):
        _logging.getLogger(lib).setLevel(_logging.WARNING)

    agent = RetrieveAgent()
    parser = argparse.ArgumentParser()
    parser.add_argument("--customer-id", required=True, type=int)
    parser.add_argument("query", nargs="*")
    args = parser.parse_args()
    q = " ".join(args.query) or input("Incident or query: ")
    out = agent.retrieve(q, customer_id=args.customer_id)
    print(json.dumps(out, indent=2, ensure_ascii=False))
