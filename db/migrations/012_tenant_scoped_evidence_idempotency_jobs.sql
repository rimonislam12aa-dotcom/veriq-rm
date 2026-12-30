-- VERIQ External B2B Evidence API — Phase 2, Batch 4A.2: Tenant-Scoped Idempotency, Jobs & Evidence Records
-- Additive idempotent PostgreSQL 16+ / Neon PostgreSQL 18.7 migration.
-- Preserves all existing 001..011 tables, constraints, triggers, and browser session behavior.
-- 1. Additively extends public.api_idempotency_keys to support either session OR organization ownership (XOR).
-- 2. Additively extends public.background_jobs to support either session OR organization ownership (XOR)
--    and safely expands identity_kind to include 'api_consumer' without fragile auto-named CHECK assumptions.
-- 3. Creates isolated public.tenant_evidence_records table keyed by (organization_id, entry_id),
--    leaving public.investigation_history strictly dedicated to browser sessions.
--
-- ROLLBACK DOCUMENTATION:
--   To revert this additive migration cleanly in an authorized maintenance window:
--   1. Drain active B2B API requests and worker jobs referencing owner_organization_id.
--   2. Remove trg_tenant_evidence_records_updated_at and drop public.tenant_evidence_records.
--   3. Remove org-scoped indexes, XOR constraints, and columns (owner_organization_id, credential_id)
--      from public.api_idempotency_keys and public.background_jobs via an authorized rollback script
--      only after verifying zero rows have owner_session_id IS NULL, then restore NOT NULL on owner_session_id
--      and original identity_kind CHECK on public.background_jobs.
--   4. DELETE FROM public.schema_migrations WHERE version = '012';

BEGIN;

-- Acquire shared migration advisory lock strictly before schema_migrations checks or DDL
SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));

DO $$
DECLARE
  v_missing TEXT;
BEGIN
  IF to_regclass('public.schema_migrations') IS NULL
     OR to_regclass('public.client_sessions') IS NULL
     OR to_regclass('public.api_idempotency_keys') IS NULL
     OR to_regclass('public.background_jobs') IS NULL
     OR to_regclass('public.organizations') IS NULL
     OR to_regclass('public.api_consumers') IS NULL
     OR to_regclass('public.api_credentials') IS NULL
     OR to_regprocedure('public.veriq_set_updated_at()') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply 001..011 migrations before 012_tenant_scoped_evidence_idempotency_jobs.sql.';
  END IF;

  SELECT string_agg(v.ver, ', ' ORDER BY v.ver)
    INTO v_missing
  FROM (
    VALUES
      ('001'), ('002'), ('003'), ('004'), ('005'),
      ('006'), ('007'), ('008'), ('009'), ('010'), ('011')
  ) AS v(ver)
  WHERE NOT EXISTS (
    SELECT 1 FROM public.schema_migrations sm WHERE sm.version = v.ver
  );

  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION
      'Prerequisite schema_migrations versions missing: % — reconcile 001..011 before applying 012.',
      v_missing;
  END IF;
END
$$;

REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC;

DO $$
DECLARE
  v_role TEXT;
  v_conname TEXT;
BEGIN
  IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '012') THEN
    RAISE NOTICE 'Migration 012 already recorded in schema_migrations — skipping duplicate execution.';
    RETURN;
  END IF;

  -- =========================================================================
  -- 1. Additively extend public.api_idempotency_keys for tenant ownership
  --    Preserves existing idx_api_idempotency_keys_scope_unique so existing
  --    session ON CONFLICT (owner_session_id, http_method, endpoint, idempotency_key)
  --    continues working identically.
  -- =========================================================================
  ALTER TABLE public.api_idempotency_keys
    ALTER COLUMN owner_session_id DROP NOT NULL;

  ALTER TABLE public.api_idempotency_keys
    ADD COLUMN IF NOT EXISTS owner_organization_id UUID REFERENCES public.organizations(id) ON DELETE CASCADE,
    ADD COLUMN IF NOT EXISTS credential_id UUID REFERENCES public.api_credentials(id) ON DELETE SET NULL;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
    WHERE conrelid = 'public.api_idempotency_keys'::regclass
      AND conname = 'fk_api_idempotency_keys_org_credential'
  ) THEN
    ALTER TABLE public.api_idempotency_keys
      ADD CONSTRAINT fk_api_idempotency_keys_org_credential
      FOREIGN KEY (owner_organization_id, credential_id)
      REFERENCES public.api_credentials(organization_id, id)
      ON DELETE SET NULL (credential_id);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
    WHERE conrelid = 'public.api_idempotency_keys'::regclass
      AND conname = 'chk_api_idempotency_keys_owner_xor'
  ) THEN
    ALTER TABLE public.api_idempotency_keys
      ADD CONSTRAINT chk_api_idempotency_keys_owner_xor CHECK (
        (owner_session_id IS NOT NULL AND owner_organization_id IS NULL AND credential_id IS NULL)
        OR (owner_session_id IS NULL AND owner_organization_id IS NOT NULL)
      );
  END IF;

  CREATE UNIQUE INDEX IF NOT EXISTS idx_api_idempotency_keys_org_scope_unique
    ON public.api_idempotency_keys (owner_organization_id, http_method, endpoint, idempotency_key)
    WHERE owner_organization_id IS NOT NULL;

  CREATE INDEX IF NOT EXISTS idx_api_idempotency_keys_org_created
    ON public.api_idempotency_keys (owner_organization_id, created_at DESC)
    WHERE owner_organization_id IS NOT NULL;

  -- =========================================================================
  -- 2. Additively extend public.background_jobs for tenant ownership
  --    Safely discovers & replaces the auto-named identity_kind CHECK from 007.
  --    Preserves existing idx_background_jobs_idempotency_unique and
  --    idx_background_jobs_active_dedup for session queue compatibility.
  -- =========================================================================
  ALTER TABLE public.background_jobs
    ALTER COLUMN owner_session_id DROP NOT NULL;

  ALTER TABLE public.background_jobs
    ADD COLUMN IF NOT EXISTS owner_organization_id UUID REFERENCES public.organizations(id) ON DELETE CASCADE,
    ADD COLUMN IF NOT EXISTS credential_id UUID REFERENCES public.api_credentials(id) ON DELETE SET NULL;

  FOR v_conname IN
    SELECT c.conname
    FROM pg_catalog.pg_constraint c
    WHERE c.conrelid = 'public.background_jobs'::regclass
      AND c.contype = 'c'
      AND c.conname <> 'chk_background_jobs_owner_xor'
      AND pg_catalog.pg_get_constraintdef(c.oid) ILIKE '%identity_kind%'
  LOOP
    EXECUTE format('ALTER TABLE public.background_jobs DROP CONSTRAINT IF EXISTS %I', v_conname);
  END LOOP;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
    WHERE conrelid = 'public.background_jobs'::regclass
      AND conname = 'chk_background_jobs_identity_kind'
  ) THEN
    ALTER TABLE public.background_jobs
      ADD CONSTRAINT chk_background_jobs_identity_kind
      CHECK (identity_kind IN ('anonymous_session', 'registered_user', 'api_consumer'));
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
    WHERE conrelid = 'public.background_jobs'::regclass
      AND conname = 'fk_background_jobs_org_credential'
  ) THEN
    ALTER TABLE public.background_jobs
      ADD CONSTRAINT fk_background_jobs_org_credential
      FOREIGN KEY (owner_organization_id, credential_id)
      REFERENCES public.api_credentials(organization_id, id)
      ON DELETE SET NULL (credential_id);
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_constraint
    WHERE conrelid = 'public.background_jobs'::regclass
      AND conname = 'chk_background_jobs_owner_xor'
  ) THEN
    ALTER TABLE public.background_jobs
      ADD CONSTRAINT chk_background_jobs_owner_xor CHECK (
        (
          owner_session_id IS NOT NULL
          AND owner_organization_id IS NULL
          AND credential_id IS NULL
          AND identity_kind IN ('anonymous_session', 'registered_user')
        )
        OR (
          owner_session_id IS NULL
          AND owner_organization_id IS NOT NULL
          AND identity_kind = 'api_consumer'
        )
      );
  END IF;

  CREATE UNIQUE INDEX IF NOT EXISTS idx_background_jobs_org_idempotency_unique
    ON public.background_jobs (owner_organization_id, job_type, idempotency_key)
    WHERE owner_organization_id IS NOT NULL AND idempotency_key IS NOT NULL;

  CREATE UNIQUE INDEX IF NOT EXISTS idx_background_jobs_org_active_dedup
    ON public.background_jobs (owner_organization_id, job_type, request_hash)
    WHERE owner_organization_id IS NOT NULL AND status IN ('queued', 'running');

  CREATE INDEX IF NOT EXISTS idx_background_jobs_org_created
    ON public.background_jobs (owner_organization_id, created_at DESC)
    WHERE owner_organization_id IS NOT NULL;

  -- =========================================================================
  -- 3. Isolated tenant evidence records (separate from investigation_history)
  -- =========================================================================
  CREATE TABLE IF NOT EXISTS public.tenant_evidence_records (
    organization_id UUID NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
    entry_id TEXT NOT NULL CHECK (length(btrim(entry_id)) BETWEEN 1 AND 128),
    consumer_id UUID,
    credential_id UUID REFERENCES public.api_credentials(id) ON DELETE SET NULL,
    language TEXT NOT NULL CHECK (language IN ('bn', 'en')),
    assessment TEXT CHECK (
      assessment IS NULL OR assessment IN (
        'Supported',
        'Refuted',
        'Mixed Evidence',
        'Insufficient Evidence',
        'Unverifiable',
        'Strongly Supported',
        'Partially Supported',
        'Not Sufficiently Supported',
        'Contradicted by Available Evidence'
      )
    ),
    source_count INTEGER NOT NULL DEFAULT 0 CHECK (source_count >= 0),
    payload_json JSONB NOT NULL CHECK (jsonb_typeof(payload_json) = 'object'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, entry_id),
    CONSTRAINT fk_tenant_evidence_records_org_consumer
      FOREIGN KEY (organization_id, consumer_id)
      REFERENCES public.api_consumers(organization_id, id)
      ON DELETE NO ACTION,
    CONSTRAINT fk_tenant_evidence_records_org_credential
      FOREIGN KEY (organization_id, credential_id)
      REFERENCES public.api_credentials(organization_id, id)
      ON DELETE SET NULL (credential_id)
  );

  CREATE INDEX IF NOT EXISTS idx_tenant_evidence_records_org_created
    ON public.tenant_evidence_records (organization_id, created_at DESC);

  CREATE INDEX IF NOT EXISTS idx_tenant_evidence_records_org_consumer
    ON public.tenant_evidence_records (organization_id, consumer_id, created_at DESC)
    WHERE consumer_id IS NOT NULL;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
    WHERE tgname = 'trg_tenant_evidence_records_updated_at'
      AND tgrelid = 'public.tenant_evidence_records'::regclass
  ) THEN
    CREATE TRIGGER trg_tenant_evidence_records_updated_at
      BEFORE UPDATE ON public.tenant_evidence_records
      FOR EACH ROW
      EXECUTE FUNCTION public.veriq_set_updated_at();
  END IF;

  -- Least-privilege defaults: deny PUBLIC and unrelated runtime/crawler/backup roles
  REVOKE ALL ON TABLE public.tenant_evidence_records FROM PUBLIC;

  FOREACH v_role IN ARRAY ARRAY[
    'veriq_api_ro',
    'veriq_crawler_rw',
    'veriq_api_admin',
    'veriq_api_history',
    'veriq_backup_ro'
  ]
  LOOP
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
      EXECUTE format('REVOKE ALL ON TABLE public.tenant_evidence_records FROM %I', v_role);
    END IF;
  END LOOP;

  -- Preserve gateway role DML if veriq_api_gateway already exists
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'veriq_api_gateway') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.api_idempotency_keys TO veriq_api_gateway';
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.background_jobs TO veriq_api_gateway';
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.tenant_evidence_records TO veriq_api_gateway';
  END IF;

  INSERT INTO public.schema_migrations (version, filename, description)
  VALUES (
    '012',
    '012_tenant_scoped_evidence_idempotency_jobs.sql',
    'Tenant-scoped idempotency/background_jobs XOR ownership and isolated tenant_evidence_records'
  )
  ON CONFLICT (version) DO NOTHING;
END
$$;

COMMIT;
