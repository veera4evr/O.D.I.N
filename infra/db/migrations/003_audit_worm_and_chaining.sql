-- ============================================================================
-- Migration 003: Canonical JSON, Advisory-Locked SHA-256 Chain & WORM Triggers
-- ============================================================================

CREATE OR REPLACE FUNCTION odin_canonical_json(val JSONB)
RETURNS TEXT
LANGUAGE SQL
IMMUTABLE
STRICT
AS $$
  SELECT CASE jsonb_typeof(val)
    WHEN 'object' THEN
      '{' || COALESCE(
        (
          SELECT string_agg(
            to_json(k)::text || ':' || odin_canonical_json(v),
            ',' ORDER BY k COLLATE "C"
          )
          FROM jsonb_each(val) AS t(k, v)
        ),
        ''
      ) || '}'
    WHEN 'array' THEN
      '[' || COALESCE(
        (
          SELECT string_agg(
            odin_canonical_json(elem),
            ',' ORDER BY ord
          )
          FROM jsonb_array_elements(val) WITH ORDINALITY AS a(elem, ord)
        ),
        ''
      ) || ']'
    WHEN 'number' THEN
      trim_scale(val::text::numeric)::text
    ELSE
      val::text
  END;
$$;

CREATE OR REPLACE FUNCTION odin_canonical_audit_payload(
  p_event_id UUID,
  p_seq_no BIGINT,
  p_tenant_id TEXT,
  p_branch_id TEXT,
  p_actor_sub TEXT,
  p_actor_tier SMALLINT,
  p_event_type TEXT,
  p_verdict TEXT,
  p_tool_name TEXT,
  p_risk_class SMALLINT,
  p_policy_decision_id UUID,
  p_obo_token_jti UUID,
  p_hitl_approval_id UUID,
  p_payload JSONB,
  p_created_at TIMESTAMPTZ
)
RETURNS TEXT
LANGUAGE SQL
IMMUTABLE
AS $$
  SELECT odin_canonical_json(
    jsonb_build_object(
      'event_id', p_event_id,
      'seq_no', p_seq_no,
      'tenant_id', p_tenant_id,
      'branch_id', p_branch_id,
      'actor_sub', p_actor_sub,
      'actor_tier', p_actor_tier,
      'event_type', p_event_type,
      'verdict', p_verdict,
      'tool_name', p_tool_name,
      'risk_class', p_risk_class,
      'policy_decision_id', p_policy_decision_id,
      'obo_token_jti', p_obo_token_jti,
      'hitl_approval_id', p_hitl_approval_id,
      'payload', COALESCE(p_payload, '{}'::jsonb),
      'created_at', to_char(p_created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
    )
  );
$$;

CREATE OR REPLACE FUNCTION odin_compute_audit_hash(
  p_canonical_payload TEXT,
  p_prev_hash CHAR(64)
)
RETURNS CHAR(64)
LANGUAGE SQL
IMMUTABLE
STRICT
AS $$
  SELECT encode(sha256(convert_to(p_canonical_payload || p_prev_hash, 'UTF8')), 'hex')::char(64);
$$;

CREATE OR REPLACE FUNCTION odin_audit_chain_insert()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
DECLARE
  v_last_seq BIGINT;
  v_last_hash CHAR(64);
  v_canonical TEXT;
BEGIN
  IF NEW.tenant_id IS NULL OR btrim(NEW.tenant_id) = '' THEN
    RAISE EXCEPTION 'SECURITY_VIOLATION: audit_logs requires non-empty tenant_id'
      USING ERRCODE = '42501';
  END IF;

  -- Serialize concurrent audit appends per tenant to prevent chain forks.
  PERFORM pg_advisory_xact_lock(hashtextextended(NEW.tenant_id, 0));

  SELECT last_seq_no, last_record_hash
    INTO v_last_seq, v_last_hash
    FROM audit_chain_heads
   WHERE tenant_id = NEW.tenant_id
   FOR UPDATE;

  IF NOT FOUND THEN
    NEW.seq_no := 1;
    NEW.prev_hash := repeat('0', 64)::char(64);
  ELSE
    NEW.seq_no := v_last_seq + 1;
    NEW.prev_hash := v_last_hash;
  END IF;

  NEW.event_id := COALESCE(NEW.event_id, gen_random_uuid());
  NEW.payload := COALESCE(NEW.payload, '{}'::jsonb);
  NEW.created_at := date_trunc('milliseconds', COALESCE(NEW.created_at, clock_timestamp()) AT TIME ZONE 'UTC') AT TIME ZONE 'UTC';

  v_canonical := odin_canonical_audit_payload(
    NEW.event_id,
    NEW.seq_no,
    NEW.tenant_id,
    NEW.branch_id,
    NEW.actor_sub,
    NEW.actor_tier,
    NEW.event_type,
    NEW.verdict,
    NEW.tool_name,
    NEW.risk_class,
    NEW.policy_decision_id,
    NEW.obo_token_jti,
    NEW.hitl_approval_id,
    NEW.payload,
    NEW.created_at
  );

  NEW.record_hash := odin_compute_audit_hash(v_canonical, NEW.prev_hash);

  INSERT INTO audit_chain_heads (tenant_id, last_seq_no, last_record_hash, updated_at)
  VALUES (NEW.tenant_id, NEW.seq_no, NEW.record_hash, now())
  ON CONFLICT (tenant_id) DO UPDATE
    SET last_seq_no = EXCLUDED.last_seq_no,
        last_record_hash = EXCLUDED.last_record_hash,
        updated_at = now();

  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION odin_audit_worm_reject()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'SECURITY_VIOLATION: audit_logs is immutable WORM storage (% is unconditionally forbidden)', TG_OP
    USING ERRCODE = '42501';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_chain_insert ON audit_logs;
CREATE TRIGGER trg_audit_logs_chain_insert
  BEFORE INSERT ON audit_logs
  FOR EACH ROW
  EXECUTE FUNCTION odin_audit_chain_insert();

DROP TRIGGER IF EXISTS trg_audit_logs_worm_ud ON audit_logs;
CREATE TRIGGER trg_audit_logs_worm_ud
  BEFORE UPDATE OR DELETE ON audit_logs
  FOR EACH ROW
  EXECUTE FUNCTION odin_audit_worm_reject();

DROP TRIGGER IF EXISTS trg_audit_logs_worm_trunc ON audit_logs;
CREATE TRIGGER trg_audit_logs_worm_trunc
  BEFORE TRUNCATE ON audit_logs
  FOR EACH STATEMENT
  EXECUTE FUNCTION odin_audit_worm_reject();
