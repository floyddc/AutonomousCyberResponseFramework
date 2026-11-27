from typing import Any, Dict, List, Optional
import config
from .retriever import retrieve_results_with_diagnostics
from .text_cleaner import clean_retrieval_text

NO_CONTEXT = "No relevant context found in the knowledge base."


def format_context(results: List[dict]) -> str:
    parts = []
    seen = set()
    for result in results:
        text = clean_retrieval_text(result["text"])
        if text and text not in seen:
            parts.append(text)
            seen.add(text)
    return "\n\n".join(parts) or NO_CONTEXT


def build_context(
    query: str,
    customer_id: int,
    k_cases: int = config.RETRIEVE_K_CASES,
    k_kb: int = config.RETRIEVE_K_KB,
    diagnostics: Optional[Dict[str, Any]] = None,
) -> str:
    results, retrieval_diagnostics = retrieve_results_with_diagnostics(
        query, customer_id=customer_id, k_cases=k_cases, k_kb=k_kb,
    )
    if diagnostics is not None:
        diagnostics.update(retrieval_diagnostics)
        diagnostics["result_count"] = len(results)
    return format_context(results)
