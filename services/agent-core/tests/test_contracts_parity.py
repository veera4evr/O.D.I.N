from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from app.contracts.models import (
    TOOL_MANIFESTS,
    AuditEvent,
    HitlRequest,
    OboTokenClaims,
    PolicyDecision,
    StrictContractModel,
    ToolInvocation,
    ToolManifest,
    get_tool_manifest,
)
from jsonschema import Draft202012Validator
from pydantic import ValidationError
from referencing import Registry, Resource

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMAS_DIR = REPO_ROOT / "packages" / "contracts" / "schemas"
VECTORS_PATH = REPO_ROOT / "packages" / "contracts" / "fixtures" / "contract-vectors.json"

SCHEMA_FILES: dict[str, tuple[str, type[StrictContractModel]]] = {
    "obo_token": ("obo-token.schema.json", OboTokenClaims),
    "policy_decision": ("policy-decision.schema.json", PolicyDecision),
    "tool_manifest": ("tool-manifest.schema.json", ToolManifest),
    "tool_invocation": ("tool-invocation.schema.json", ToolInvocation),
    "hitl_request": ("hitl-request.schema.json", HitlRequest),
    "audit_event": ("audit-event.schema.json", AuditEvent),
}


def _build_registry() -> tuple[Registry[Any], dict[str, dict[str, Any]]]:
    loaded: dict[str, dict[str, Any]] = {}
    registry: Registry[Any] = Registry()
    for path in sorted(SCHEMAS_DIR.glob("*.schema.json")):
        schema = json.loads(path.read_text(encoding="utf-8"))
        loaded[path.name] = schema
        resource = Resource.from_contents(schema)
        if "$id" in schema:
            registry = registry.with_resource(schema["$id"], resource)
        registry = registry.with_resource(path.name, resource)
    return registry, loaded


def _validate_with_jsonschema(
    schema: dict[str, Any],
    registry: Registry[Any],
    payload: dict[str, Any],
) -> None:
    validator = Draft202012Validator(
        schema,
        registry=registry,
        format_checker=Draft202012Validator.FORMAT_CHECKER,
    )
    validator.validate(payload)


def test_schema_structure_parity_between_json_schema_and_pydantic() -> None:
    _, loaded = _build_registry()

    for contract_name, (filename, model_cls) in SCHEMA_FILES.items():
        canonical = loaded[filename]
        pydantic_schema = model_cls.model_json_schema()

        canonical_props = set(canonical["properties"].keys())
        pydantic_props = set(pydantic_schema["properties"].keys())
        assert canonical_props == pydantic_props, f"{contract_name} property keys drifted"

        canonical_required = set(canonical["required"])
        # Optional properties like authorized_branches are omitted from Pydantic required
        # when defaulted to None; verify every canonical required field has no default in Pydantic
        for field_name in canonical_required:
            field_info = model_cls.model_fields[field_name]
            assert field_info.is_required(), (
                f"{contract_name}.{field_name} is required in JSON Schema but optional in Pydantic"
            )
        assert canonical.get("additionalProperties") is False
        assert pydantic_schema.get("additionalProperties") is False


def test_tool_manifest_registry_matches_ts_parity() -> None:
    assert len(TOOL_MANIFESTS) == 12
    assert get_tool_manifest("erp.unknown.tool") is None
    registry, loaded = _build_registry()
    schema = loaded["tool-manifest.schema.json"]

    for manifest in TOOL_MANIFESTS.values():
        _validate_with_jsonschema(schema, registry, manifest.model_dump())


def test_shared_contract_vectors_parity() -> None:
    registry, loaded = _build_registry()
    vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))

    for contract_name, (filename, model_cls) in SCHEMA_FILES.items():
        schema = loaded[filename]
        suite = vectors[contract_name]

        for item in suite["valid"]:
            payload = item["payload"]
            _validate_with_jsonschema(schema, registry, payload)
            parsed = model_cls.model_validate(payload)
            assert parsed is not None

        for item in suite["invalid"]:
            payload = item["payload"]
            # Must be rejected by at least JSON Schema+Pydantic parity layer;
            # specifically Pydantic must reject EVERY invalid vector identically to TS validator.
            with pytest.raises(ValidationError, match=r".+"):
                model_cls.model_validate(payload)
            # If JSON Schema catches it too (when not a cross-field timestamp/reason check),
            # assert non-schema checks match TS extra checks.
            if contract_name not in ("obo_token", "policy_decision") or item["name"] not in (
                "expired_or_non_increasing_exp",
                "allow_with_deny_reason_code",
            ):
                with pytest.raises(jsonschema.ValidationError):
                    _validate_with_jsonschema(schema, registry, payload)
