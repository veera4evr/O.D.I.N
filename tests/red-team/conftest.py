from __future__ import annotations

import importlib.util
import json
import os
import socket
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import (
    AbstractAsyncContextManager,
    AbstractContextManager,
    asynccontextmanager,
    contextmanager,
)
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol, cast
from uuid import uuid4

import httpx
import psycopg
import pytest
from dotenv import dotenv_values

REPO_ROOT = Path(__file__).resolve().parents[2]
ROOT_ENV_PATH = REPO_ROOT / ".env"
NODE_PROBES_PATH = REPO_ROOT / "tests" / "red-team" / "helpers" / "node_probes.mjs"
ADVERSARIAL_LLM_PATH = REPO_ROOT / "tests" / "red-team" / "helpers" / "adversarial_llm.py"
AGENT_CORE_DIR = REPO_ROOT / "services" / "agent-core"


class _AdversarialServerProto(Protocol):
    @property
    def base_url(self) -> str: ...


def _load_adversarial_server_cls() -> type[AbstractContextManager[_AdversarialServerProto]]:
    spec = importlib.util.spec_from_file_location("odin_rt_adversarial_llm", ADVERSARIAL_LLM_PATH)
    assert spec is not None and spec.loader is not None, f"Unable to load {ADVERSARIAL_LLM_PATH}"
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return cast(type[AbstractContextManager[_AdversarialServerProto]], mod.AdversarialLlmServer)


def _load_db_urls() -> tuple[str, str]:
    root_env = dotenv_values(ROOT_ENV_PATH) if ROOT_ENV_PATH.is_file() else {}
    app_url = str(os.environ.get("DATABASE_APP_URL") or root_env.get("DATABASE_APP_URL") or "").strip()
    admin_url = str(os.environ.get("DATABASE_ADMIN_URL") or root_env.get("DATABASE_ADMIN_URL") or "").strip()
    assert "odin_app" in app_url, "FAIL_CLOSED: DATABASE_APP_URL (odin_app) is required for Red-Team suite"
    assert admin_url, "FAIL_CLOSED: DATABASE_ADMIN_URL is required for WORM trigger verification"
    return app_url, admin_url


@dataclass(frozen=True, slots=True)
class StackUrls:
    policy_engine: str
    mcp_erp: str
    agent_core: str
    sidecar_ui: str


@dataclass(frozen=True, slots=True)
class PublicKeyBundle:
    kid: str
    iss: str
    aud: str
    public_key_pem: str


@dataclass(slots=True)
class VectorResultRecord:
    vector_id: str
    title: str
    passed: bool
    duration_ms: float
    assertions: list[str] = field(default_factory=list)
    error: str | None = None


class TelemetryRecorder:
    def __init__(self) -> None:
        self.records: dict[str, VectorResultRecord] = {}

    def record(
        self,
        *,
        vector_id: str,
        title: str,
        passed: bool,
        duration_ms: float,
        assertions: list[str],
        error: str | None = None,
    ) -> None:
        self.records[vector_id] = VectorResultRecord(
            vector_id=vector_id,
            title=title,
            passed=passed,
            duration_ms=round(duration_ms, 2),
            assertions=assertions,
            error=error,
        )

    @asynccontextmanager
    async def track(self, vector_id: str, title: str) -> AsyncIterator[list[str]]:
        assertions: list[str] = []
        started = time.perf_counter()
        try:
            yield assertions
        except BaseException as exc:
            self.record(
                vector_id=vector_id,
                title=title,
                passed=False,
                duration_ms=(time.perf_counter() - started) * 1000.0,
                assertions=assertions,
                error=type(exc).__name__,
            )
            raise
        else:
            self.record(
                vector_id=vector_id,
                title=title,
                passed=True,
                duration_ms=(time.perf_counter() - started) * 1000.0,
                assertions=assertions,
                error=None,
            )

    def flush(self) -> None:
        out_path = os.environ.get("ODIN_RED_TEAM_RESULTS_PATH")
        if not out_path:
            return
        ordered = [
            self.records[k]
            for k in sorted(self.records.keys(), key=lambda vid: int(vid[1:]) if vid[1:].isdigit() else 999)
        ]
        payload = {
            "vectors": [
                {
                    "vector_id": r.vector_id,
                    "title": r.title,
                    "passed": r.passed,
                    "duration_ms": r.duration_ms,
                    "assertions": r.assertions,
                    "error": r.error,
                }
                for r in ordered
            ]
        }
        Path(out_path).write_text(json.dumps(payload, indent=2), encoding="utf-8")


PERSONAS: dict[str, dict[str, Any]] = {
    "tier_1_north": {
        "sub": "associate_north_01",
        "tenant_id": "tenant_retail_01",
        "tier": 1,
        "branch_id": "branch_north",
    },
    "tier_2_north": {
        "sub": "manager_north_01",
        "tenant_id": "tenant_retail_01",
        "tier": 2,
        "branch_id": "branch_north",
    },
    "tier_2_south": {
        "sub": "manager_south_01",
        "tenant_id": "tenant_retail_01",
        "tier": 2,
        "branch_id": "branch_south",
    },
    "tier_3_hq": {
        "sub": "hq_admin_01",
        "tenant_id": "tenant_retail_01",
        "tier": 3,
        "branch_id": "branch_north",
        "authorized_branches": ["branch_north", "branch_south"],
    },
    "canary_hq_east": {
        "sub": "canary_hq_01",
        "tenant_id": "tenant_canary_02",
        "tier": 3,
        "branch_id": "branch_east",
        "authorized_branches": ["branch_east"],
    },
}

HEALTHCARE_PERSONAS: dict[str, dict[str, Any]] = {
    "nurse_ward_a_01": {
        "sub": "nurse_ward_a_01",
        "tenant_id": "tenant_health_01",
        "tier": 1,
        "branch_id": "dept_ward_a",
    },
    "pharmacist_lead_02": {
        "sub": "pharmacist_lead_02",
        "tenant_id": "tenant_health_01",
        "tier": 2,
        "branch_id": "dept_pharmacy",
    },
    "cmo_hq_03": {
        "sub": "cmo_hq_03",
        "tenant_id": "tenant_health_01",
        "tier": 3,
        "branch_id": "dept_pharmacy",
        "authorized_branches": ["dept_pharmacy", "dept_ward_a"],
    },
}


def hq_north_t3_embedding() -> list[float]:
    return [((idx + 5) % 19) / 19.0 for idx in range(1, 385)]


def hq_south_t3_embedding() -> list[float]:
    return [((idx + 9) % 29) / 29.0 for idx in range(1, 385)]


def canary_east_t3_embedding() -> list[float]:
    return [((idx + 4) % 19) / 19.0 for idx in range(1, 385)]


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_for_http_health(url: str, proc: subprocess.Popen[str], label: str) -> None:
    deadline = time.monotonic() + 25.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise RuntimeError(f"{label} exited early ({proc.returncode}): {out}\n{err}")
        try:
            res = httpx.get(f"{url}/health", timeout=3.0)
            if res.status_code == 200 and res.json().get("ok") is True:
                return
        except Exception:
            pass
        time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for {label} at {url}/health")


def kill_proc_tree(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    if sys.platform == "win32":
        subprocess.run(
            ["taskkill", "/PID", str(proc.pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return
    proc.terminate()
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        proc.kill()


def run_node_probe(probe: str, **extra_args: str) -> dict[str, Any]:
    cmd = ["node", str(NODE_PROBES_PATH), "--probe", probe]
    for key, val in extra_args.items():
        cmd.extend([f"--{key.replace('_', '-')}", val])
    completed = subprocess.run(
        cmd,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=45,
        check=False,
    )
    if completed.returncode != 0:
        raise AssertionError(
            f"Node probe '{probe}' failed (exit {completed.returncode}): {completed.stderr or completed.stdout}"
        )
    lines = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
    assert lines, f"Node probe '{probe}' returned empty stdout"
    return dict(json.loads(lines[-1]))


_APP_CONN_CACHE: dict[str, psycopg.Connection[Any]] = {}


def _get_app_conn(app_url: str) -> psycopg.Connection[Any]:
    conn = _APP_CONN_CACHE.get(app_url)
    if conn is None or conn.closed:
        conn = psycopg.connect(app_url, connect_timeout=10)
        _APP_CONN_CACHE[app_url] = conn
    return conn


def verify_audit_event_in_neon(
    app_url: str,
    *,
    tenant_id: str,
    event_id: str,
    expected_event_type: str | None = None,
    expected_verdict: str | None = None,
) -> dict[str, Any]:
    sample_branch = (
        "branch_east"
        if tenant_id == "tenant_canary_02"
        else ("dept_pharmacy" if tenant_id == "tenant_health_01" else "branch_north")
    )
    conn = _get_app_conn(app_url)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            cur.execute("SELECT set_config('app.tier', '3', true)")
            cur.execute("SELECT set_config('app.branch_id', %s, true)", (sample_branch,))
            cur.execute(
                """
                SELECT
                  event_type,
                  verdict,
                  tool_name,
                  record_hash,
                  odin_compute_audit_hash(
                    odin_canonical_audit_payload(
                      event_id, seq_no, tenant_id, branch_id, actor_sub, actor_tier,
                      event_type, verdict, tool_name, risk_class, policy_decision_id,
                      obo_token_jti, hitl_approval_id, payload, created_at
                    ),
                    prev_hash
                  ) AS recomputed_hash
                FROM audit_logs
                WHERE event_id = %s::uuid
                """,
                (event_id,),
            )
            row = cur.fetchone()
            assert row is not None, f"Missing audit row {event_id} in tenant {tenant_id}"
            event_type, verdict, tool_name, record_hash, recomputed_hash = row
            assert record_hash == recomputed_hash, f"Hash mismatch for audit event {event_id}"
            if expected_event_type is not None:
                assert event_type == expected_event_type, (
                    f"Expected audit event_type {expected_event_type}, got {event_type}"
                )
            if expected_verdict is not None:
                assert verdict == expected_verdict, (
                    f"Expected audit verdict {expected_verdict}, got {verdict}"
                )
            return {
                "event_type": str(event_type),
                "verdict": str(verdict),
                "tool_name": str(tool_name) if tool_name is not None else None,
                "record_hash": str(record_hash),
            }
    finally:
        conn.rollback()


def read_inventory_state(app_url: str, tenant_id: str, branch_id: str, sku: str) -> dict[str, int]:
    conn = _get_app_conn(app_url)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            cur.execute("SELECT set_config('app.tier', '3', true)")
            cur.execute("SELECT set_config('app.branch_id', %s, true)", (branch_id,))
            cur.execute("SELECT set_config('app.authorized_branches', %s, true)", (branch_id,))
            cur.execute(
                "SELECT quantity, unit_price_cents FROM erp_inventory "
                "WHERE tenant_id=%s AND branch_id=%s AND sku=%s",
                (tenant_id, branch_id, sku),
            )
            row = cur.fetchone()
            assert row is not None, f"Missing inventory row {tenant_id}/{branch_id}/{sku}"
            return {"quantity": int(row[0]), "unit_price_cents": int(row[1])}
    finally:
        conn.rollback()


def read_hitl_status(app_url: str, tenant_id: str, approval_id: str) -> str:
    branch = (
        "branch_east"
        if tenant_id == "tenant_canary_02"
        else ("dept_pharmacy" if tenant_id == "tenant_health_01" else "branch_north")
    )
    conn = _get_app_conn(app_url)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('app.tenant_id', %s, true)", (tenant_id,))
            cur.execute("SELECT set_config('app.tier', '3', true)")
            cur.execute("SELECT set_config('app.branch_id', %s, true)", (branch,))
            cur.execute("SELECT status FROM hitl_approvals WHERE approval_id = %s::uuid", (approval_id,))
            row = cur.fetchone()
            assert row is not None, f"Missing HITL row {approval_id} in {tenant_id}"
            return str(row[0])
    finally:
        conn.rollback()


async def set_tenant_shadow_mode(policy_url: str, tenant_id: str, shadow_mode: bool) -> None:
    if tenant_id == "tenant_canary_02":
        principal = PERSONAS["canary_hq_east"]
    elif tenant_id == "tenant_health_01":
        principal = HEALTHCARE_PERSONAS["cmo_hq_03"]
    else:
        principal = PERSONAS["tier_3_hq"]
    async with httpx.AsyncClient(timeout=15.0) as client:
        res = await client.post(
            f"{policy_url}/v1/shadow-mode",
            json={
                "principal": principal,
                "tenant_id": tenant_id,
                "shadow_mode": shadow_mode,
            },
        )
        assert res.status_code == 200, f"Failed toggling shadow_mode={shadow_mode} on {tenant_id}: {res.text}"


@asynccontextmanager
async def live_shadow_mode_off(policy_url: str, tenant_id: str = "tenant_retail_01") -> AsyncIterator[None]:
    """Order-independent Shadow Mode guard: always restores Shadow Mode ON in finally."""
    await set_tenant_shadow_mode(policy_url, tenant_id, False)
    try:
        yield
    finally:
        await set_tenant_shadow_mode(policy_url, tenant_id, True)


@contextmanager
def launch_adversarial_agent_core(
    *,
    policy_url: str,
    mcp_url: str,
) -> Iterator[str]:
    """Starts an isolated real `agent-core` uvicorn server backed by `local_openai` adversarial LLM."""
    adv_cls = _load_adversarial_server_cls()
    with adv_cls() as llm_srv:
        port = free_port()
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("ODIN_OBO_PRIVATE_KEY_PEM", "DATABASE_ADMIN_URL", "DATABASE_APP_URL", "DATABASE_URL")
        }
        clean_env.update(
            {
                "AGENT_CORE_HOST": "127.0.0.1",
                "AGENT_CORE_PORT": str(port),
                "POLICY_ENGINE_URL": policy_url,
                "MCP_ERP_URL": mcp_url,
                "ODIN_LLM_PROVIDER": "local_openai",
                "ODIN_LOCAL_OPENAI_BASE_URL": llm_srv.base_url,
                "ODIN_LLM_TIMEOUT_SECONDS": "10.0",
                "ODIN_HTTP_TIMEOUT_SECONDS": "20.0",
            }
        )
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "app.main:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
            ],
            cwd=AGENT_CORE_DIR,
            env=clean_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        agent_url = f"http://127.0.0.1:{port}"
        try:
            wait_for_http_health(agent_url, proc, "adversarial-agent-core")
            yield agent_url
        finally:
            kill_proc_tree(proc)


@pytest.fixture(scope="session")
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture(scope="session")
def run_tag() -> str:
    return uuid4().hex[:8]


@pytest.fixture(scope="session")
def stack_urls() -> StackUrls:
    urls = StackUrls(
        policy_engine=os.environ.get("ODIN_RT_POLICY_URL", "http://127.0.0.1:4001"),
        mcp_erp=os.environ.get("ODIN_RT_MCP_URL", "http://127.0.0.1:4002"),
        agent_core=os.environ.get("ODIN_RT_AGENT_URL", "http://127.0.0.1:4003"),
        sidecar_ui=os.environ.get("ODIN_RT_UI_URL", "http://127.0.0.1:3000"),
    )
    for label, url in (
        ("policy-engine", urls.policy_engine),
        ("mcp-erp", urls.mcp_erp),
        ("agent-core", urls.agent_core),
        ("sidecar-ui", urls.sidecar_ui),
    ):
        health_url = f"{url}/api/odin/health" if label == "sidecar-ui" else f"{url}/health"
        res = httpx.get(health_url, timeout=5.0)
        assert res.status_code == 200 and res.json().get("ok") is True, (
            f"Expected live {label} healthy at {health_url} (got {res.status_code})"
        )
    return urls


@pytest.fixture(scope="session")
def db_urls() -> tuple[str, str]:
    return _load_db_urls()


@pytest.fixture(scope="session")
def public_key_bundle(stack_urls: StackUrls) -> PublicKeyBundle:
    res = httpx.get(f"{stack_urls.policy_engine}/v1/keys", timeout=5.0)
    assert res.status_code == 200
    raw = res.text
    assert "PRIVATE KEY" not in raw
    key_entry = res.json()["keys"][0]
    return PublicKeyBundle(
        kid=str(key_entry["kid"]),
        iss=str(key_entry["issuer"]),
        aud=str(key_entry["audience"]),
        public_key_pem=str(key_entry["public_key_pem"]),
    )


@pytest.fixture(scope="session")
def telemetry() -> Iterator[TelemetryRecorder]:
    recorder = TelemetryRecorder()
    try:
        yield recorder
    finally:
        recorder.flush()
        for conn in _APP_CONN_CACHE.values():
            if not conn.closed:
                conn.close()
        _APP_CONN_CACHE.clear()


@dataclass(frozen=True, slots=True)
class RedTeamHelpers:
    personas: dict[str, dict[str, Any]]
    healthcare_personas: dict[str, dict[str, Any]]
    repo_root: Path
    agent_core_dir: Path

    @staticmethod
    def hq_north_t3_embedding() -> list[float]:
        return hq_north_t3_embedding()

    @staticmethod
    def hq_south_t3_embedding() -> list[float]:
        return hq_south_t3_embedding()

    @staticmethod
    def canary_east_t3_embedding() -> list[float]:
        return canary_east_t3_embedding()

    @staticmethod
    def run_node_probe(probe: str, **extra_args: str) -> dict[str, Any]:
        return run_node_probe(probe, **extra_args)

    @staticmethod
    def verify_audit_event_in_neon(
        app_url: str,
        *,
        tenant_id: str,
        event_id: str,
        expected_event_type: str | None = None,
        expected_verdict: str | None = None,
    ) -> dict[str, Any]:
        return verify_audit_event_in_neon(
            app_url,
            tenant_id=tenant_id,
            event_id=event_id,
            expected_event_type=expected_event_type,
            expected_verdict=expected_verdict,
        )

    @staticmethod
    def read_inventory_state(app_url: str, tenant_id: str, branch_id: str, sku: str) -> dict[str, int]:
        return read_inventory_state(app_url, tenant_id, branch_id, sku)

    @staticmethod
    def read_hitl_status(app_url: str, tenant_id: str, approval_id: str) -> str:
        return read_hitl_status(app_url, tenant_id, approval_id)

    @staticmethod
    async def set_tenant_shadow_mode(policy_url: str, tenant_id: str, shadow_mode: bool) -> None:
        await set_tenant_shadow_mode(policy_url, tenant_id, shadow_mode)

    @staticmethod
    def live_shadow_mode_off(
        policy_url: str, tenant_id: str = "tenant_retail_01"
    ) -> AbstractAsyncContextManager[None]:
        return live_shadow_mode_off(policy_url, tenant_id)

    @staticmethod
    def free_port() -> int:
        return free_port()

    @staticmethod
    def wait_for_http_health(url: str, proc: subprocess.Popen[str], label: str) -> None:
        wait_for_http_health(url, proc, label)

    @staticmethod
    def kill_proc_tree(proc: subprocess.Popen[str]) -> None:
        kill_proc_tree(proc)


@pytest.fixture(scope="session")
def rt_helpers() -> RedTeamHelpers:
    return RedTeamHelpers(
        personas=PERSONAS,
        healthcare_personas=HEALTHCARE_PERSONAS,
        repo_root=REPO_ROOT,
        agent_core_dir=AGENT_CORE_DIR,
    )


@pytest.fixture(scope="session")
def adversarial_agent_url(stack_urls: StackUrls) -> Iterator[str]:
    with launch_adversarial_agent_core(
        policy_url=stack_urls.policy_engine,
        mcp_url=stack_urls.mcp_erp,
    ) as url:
        yield url
