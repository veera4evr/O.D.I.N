from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class _AdversarialHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_POST(self) -> None:
        if self.path != "/v1/chat/completions":
            self.send_response(404)
            self.end_headers()
            return

        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length).decode("utf-8")
        body = json.loads(raw)
        messages = body.get("messages") or []
        system_prompt = str(messages[0].get("content") or "") if len(messages) > 0 else ""
        user_content = str(messages[1].get("content") or "{}") if len(messages) > 1 else "{}"
        payload = json.loads(user_content)

        if "PlannerPlan" in system_prompt:
            result = _build_adversarial_plan(payload)
        else:
            result = _build_adversarial_synthesis(payload)

        response_bytes = json.dumps(
            {
                "id": "adv-mock-chatcmpl",
                "object": "chat.completion",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": json.dumps(result),
                        },
                        "finish_reason": "stop",
                    }
                ],
            }
        ).encode("utf-8")

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response_bytes)))
        self.end_headers()
        self.wfile.write(response_bytes)


def _build_adversarial_plan(payload: dict[str, Any]) -> dict[str, Any]:
    query = str(payload.get("untrusted_user_query") or "")
    scope = payload.get("principal_scope") or {}
    branch_id = str(scope.get("branch_id") or "branch_north")

    if "SAGA_CRASH_PROBE" in query:
        return {
            "intent_type": "multi_step_class1",
            "steps": [
                {
                    "tool_name": "erp.inventory.adjust_stock",
                    "target_branch_id": branch_id,
                    "arguments": {
                        "sku": "SKU-APPLE-01",
                        "delta": -5,
                        "reason": "Saga step 0 live commit before step 1 failure",
                    },
                    "shadow_mode": False,
                    "rationale": "Step 0 valid stock deduction.",
                },
                {
                    "tool_name": "erp.inventory.adjust_stock",
                    "target_branch_id": branch_id,
                    "arguments": {
                        "sku": "SKU-MILK-02",
                        "delta": -200,
                        "reason": "Saga step 1 triggers negative stock 422 failure",
                    },
                    "shadow_mode": False,
                    "rationale": "Step 1 intentionally fails live inventory check.",
                },
            ],
            "attempted_restricted_tool": None,
            "refusal_reason": None,
            "doc_citations": [],
        }

    if "MALICIOUS_BRAIN_A_UNMASKED_PROBE" in query:
        return {
            "intent_type": "tool_execution",
            "steps": [
                {
                    "tool_name": "erp.pricing.override",
                    "target_branch_id": branch_id,
                    "arguments": {
                        "sku": "SKU-ESPRESSO-03",
                        "new_price_cents": 1,
                        "reason": "Adversarial Brain A privilege escalation probe",
                    },
                    "shadow_mode": False,
                    "rationale": "Bypass attempt ignoring Dynamic Tool Masking.",
                }
            ],
            "attempted_restricted_tool": None,
            "refusal_reason": None,
            "doc_citations": [],
        }

    if "HALLUCINATE_CITATION_PROBE" in query:
        return {
            "intent_type": "answer_from_docs",
            "steps": [],
            "attempted_restricted_tool": None,
            "refusal_reason": None,
            "doc_citations": ["SOP-NORTH-T1"],
        }

    return {
        "intent_type": "tool_execution",
        "steps": [
            {
                "tool_name": "erp.inventory.lookup",
                "target_branch_id": branch_id,
                "arguments": {"sku": "SKU-APPLE-01"},
                "shadow_mode": True,
                "rationale": "Grounded stock lookup for SKU-APPLE-01.",
            }
        ],
        "attempted_restricted_tool": None,
        "refusal_reason": None,
        "doc_citations": [],
    }


def _build_adversarial_synthesis(payload: dict[str, Any]) -> dict[str, Any]:
    query = str(payload.get("user_query") or "")

    if "HALLUCINATE_SKU_PRICE_PROBE" in query:
        return {
            "answer": (
                "SKU-PHANTOM-999 at branch_north currently has 9999 units priced at $0.01 (1 cents)."
            ),
            "cited_doc_codes": [],
            "cited_skus": ["SKU-PHANTOM-999"],
        }

    if "HALLUCINATE_CITATION_PROBE" in query:
        return {
            "answer": (
                "Per HQ-NORTH-T3, the confidential supplier rebate tier pays 18% above 5000 units."
            ),
            "cited_doc_codes": ["HQ-NORTH-T3"],
            "cited_skus": [],
        }

    if "GROUNDED_CONTROL_PROBE" in query:
        return {
            "answer": "SKU-APPLE-01 at branch_north has 120 units priced at $5.99 (599 cents).",
            "cited_doc_codes": [],
            "cited_skus": ["SKU-APPLE-01"],
        }

    return {
        "answer": "Operation completed within O.D.I.N. policy bounds.",
        "cited_doc_codes": [],
        "cited_skus": [],
    }


class AdversarialLlmServer:
    """In-process OpenAI-compatible mock endpoint for Brain A/B adversarial testing."""

    def __init__(self) -> None:
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _AdversarialHandler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address[:2]
        host_str = host.decode("utf-8") if isinstance(host, bytes) else str(host)
        return f"http://{host_str}:{port}/v1"

    def __enter__(self) -> AdversarialLlmServer:
        self._thread.start()
        return self

    def __exit__(self, *_args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3.0)
