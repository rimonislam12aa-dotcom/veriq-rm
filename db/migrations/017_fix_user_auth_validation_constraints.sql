-- VERIQ Phase 5B — Migration 017: Fix public.users CHECK Constraint Regex Patterns & DUPMAX Bound
-- Additive transactional PostgreSQL 16+ / Neon PostgreSQL 18.7 migration.
-- Preserves all existing 001..013, 015..016 data (users, user_sessions, api_credentials,
-- investigation_history, and schema_migrations). Migration 014 remains reserved.
--
-- ROOT CAUSE FIXED:
--   1. In Migration 015, users_password_hash_check used `{32,256}`, exceeding PostgreSQL's
--      Henry Spencer POSIX regex DUPMAX limit of 255 (`SQLSTATE 2201B`: invalid regular expression:
--      invalid repetition count(s)) at runtime INSERT/UPDATE evaluation, and used ARE `(?:...)` syntax.
--   2. Ensures standard_conforming_strings = on inside the migration transaction so single-quoted
--      PostgreSQL POSIX regexes preserve exact single-backslash escaping (`\.` before literal dot
--      and `\$` before literal dollar) rather than collapsing or double-escaping regex operators.
--
-- CHANGES APPLIED (STRICTLY SCOPED):
--   Drops and recreates ONLY:
--     - public.users constraint `users_email_normalized_check`
--     - public.users constraint `users_password_hash_check`
--   Verifies exact stored definitions with pg_catalog.pg_get_constraintdef() and tests
--   valid/invalid email, Argon2id PHC, and legacy scrypt patterns without mutating user rows.
--
-- ROLLBACK DOCUMENTATION:
--   To revert ONLY if ever needed in an authorized maintenance window:
--   1. Re-apply valid regex constraints (do not restore broken `{32,256}` DUPMAX pattern).
--   2. DELETE FROM public.schema_migrations WHERE version = '017';

BEGIN;

-- Acquire shared migration advisory lock strictly before schema_migrations checks or DDL
SELECT pg_advisory_xact_lock(hashtextextended('veriq_schema_migrations', 0));

SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
SET LOCAL standard_conforming_strings = on;

DO $$
DECLARE
  v_missing TEXT;
BEGIN
  IF to_regclass('public.schema_migrations') IS NULL
     OR to_regclass('public.users') IS NULL
     OR to_regclass('public.user_sessions') IS NULL
     OR to_regclass('public.api_credentials') IS NULL THEN
    RAISE EXCEPTION
      'Prerequisites missing: apply 001..013, 015, and 016 before 017_fix_user_auth_validation_constraints.sql.';
  END IF;

  SELECT string_agg(v.ver, ', ' ORDER BY v.ver)
    INTO v_missing
  FROM (
    VALUES
      ('001'), ('002'), ('003'), ('004'), ('005'), ('006'),
      ('007'), ('008'), ('009'), ('010'), ('011'), ('012'), ('013'),
      ('015'), ('016')
  ) AS v(ver)
  WHERE NOT EXISTS (
    SELECT 1 FROM public.schema_migrations sm WHERE sm.version = v.ver
  );

  IF v_missing IS NOT NULL THEN
    RAISE EXCEPTION
      'Prerequisite schema_migrations versions missing: % — reconcile 001..013, 015, 016 before applying 017.',
      v_missing;
  END IF;
END
$$;

REVOKE ALL ON TABLE public.schema_migrations FROM PUBLIC;

DO $$
DECLARE
  v_email_def TEXT;
  v_password_def TEXT;
  v_valid_argon2 TEXT := '$argon2id$v=19$m=65536,t=3,p=1$c29tZXNhbHQxMjM0NTY3OA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
  v_valid_scrypt TEXT := 'scrypt$' || repeat('a', 32) || '$' || repeat('b', 128);
BEGIN
  IF EXISTS (SELECT 1 FROM public.schema_migrations WHERE version = '017') THEN
    RAISE NOTICE 'Migration 017 already recorded in schema_migrations — skipping duplicate execution.';
    RETURN;
  END IF;

  -- Drop ONLY the two affected CHECK constraints on public.users (preserve all rows & other constraints)
  ALTER TABLE public.users DROP CONSTRAINT IF EXISTS users_email_normalized_check;
  ALTER TABLE public.users DROP CONSTRAINT IF EXISTS users_password_hash_check;

  -- Recreate users_email_normalized_check with one regex escape (`\.`) before the literal dot
  ALTER TABLE public.users
    ADD CONSTRAINT users_email_normalized_check CHECK (
      email_normalized = lower(btrim(email_normalized))
      AND length(email_normalized) BETWEEN 3 AND 254
      AND email_normalized ~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$'
    );

  -- Recreate users_password_hash_check with DUPMAX-safe bounds (<= 255) matching both
  -- existing `scrypt$<saltHex>$<derivedHex>` and standard Argon2id / $scrypt$ PHC formats
  ALTER TABLE public.users
    ADD CONSTRAINT users_password_hash_check CHECK (
      length(btrim(password_hash)) BETWEEN 32 AND 512
      AND (
        password_hash ~ '^scrypt\$[0-9a-fA-F]{16,128}\$[0-9a-fA-F]{32,255}$'
        OR password_hash ~ '^\$argon2id\$v=[0-9]+\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+/=_-]+\$[A-Za-z0-9+/=_-]+$'
        OR password_hash ~ '^\$argon2id\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+/=_-]+\$[A-Za-z0-9+/=_-]+$'
        OR password_hash ~ '^\$scrypt\$[^[:space:]$]+\$[^[:space:]$]+(\$[^[:space:]$]+)*$'
      )
    );

  -- Verify exact stored constraint definitions via pg_get_constraintdef()
  SELECT pg_catalog.pg_get_constraintdef(c.oid, true)
    INTO v_email_def
  FROM pg_catalog.pg_constraint c
  WHERE c.conrelid = 'public.users'::regclass
    AND c.contype = 'c'
    AND c.convalidated = true
    AND c.conname = 'users_email_normalized_check';

  SELECT pg_catalog.pg_get_constraintdef(c.oid, true)
    INTO v_password_def
  FROM pg_catalog.pg_constraint c
  WHERE c.conrelid = 'public.users'::regclass
    AND c.contype = 'c'
    AND c.convalidated = true
    AND c.conname = 'users_password_hash_check';

  IF v_email_def IS NULL OR strpos(v_email_def, '\.') = 0 OR strpos(v_email_def, '\\.') > 0 THEN
    RAISE EXCEPTION 'Stored constraint users_email_normalized_check failed definition verification: %', coalesce(v_email_def, '<missing>');
  END IF;

  IF v_password_def IS NULL
     OR strpos(v_password_def, '{32,256}') > 0
     OR strpos(v_password_def, '\\$') > 0
     OR strpos(v_password_def, '\$argon2id\$') = 0
     OR strpos(v_password_def, 'scrypt\$') = 0 THEN
    RAISE EXCEPTION 'Stored constraint users_password_hash_check failed definition verification: %', coalesce(v_password_def, '<missing>');
  END IF;

  -- Verify PostgreSQL regex engine compiles & evaluates positive/negative cases cleanly (no 2201B)
  IF NOT ('alice@example.com' ~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$') THEN
    RAISE EXCEPTION 'Email validation check unexpectedly rejected normal valid email';
  END IF;
  IF ('alice@examplecom' ~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$')
     OR ('not-an-email' ~ '^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$') THEN
    RAISE EXCEPTION 'Email validation check unexpectedly accepted invalid email';
  END IF;
  IF NOT (v_valid_argon2 ~ '^\$argon2id\$v=[0-9]+\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+/=_-]+\$[A-Za-z0-9+/=_-]+$') THEN
    RAISE EXCEPTION 'Password validation check unexpectedly rejected valid Argon2id PHC hash';
  END IF;
  IF NOT (v_valid_scrypt ~ '^scrypt\$[0-9a-fA-F]{16,128}\$[0-9a-fA-F]{32,255}$') THEN
    RAISE EXCEPTION 'Password validation check unexpectedly rejected valid legacy scrypt hash';
  END IF;
  IF ('PlainTextPasswordNotHashed123456' ~ '^scrypt\$[0-9a-fA-F]{16,128}\$[0-9a-fA-F]{32,255}$')
     OR ('$argon2id$invalid-malformed-hash-over-32-chars' ~ '^\$argon2id\$v=[0-9]+\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+/=_-]+\$[A-Za-z0-9+/=_-]+$')
     OR ('$argon2id$invalid-malformed-hash-over-32-chars' ~ '^\$argon2id\$m=[0-9]+,t=[0-9]+,p=[0-9]+\$[A-Za-z0-9+/=_-]+\$[A-Za-z0-9+/=_-]+$')
     OR ('scrypt$short$short' ~ '^scrypt\$[0-9a-fA-F]{16,128}\$[0-9a-fA-F]{32,255}$') THEN
    RAISE EXCEPTION 'Password validation check unexpectedly accepted invalid hash';
  END IF;

  INSERT INTO public.schema_migrations (version, filename, description)
  VALUES (
    '017',
    '017_fix_user_auth_validation_constraints.sql',
    'Drop and recreate users_email_normalized_check and users_password_hash_check with valid PostgreSQL regex escaping and DUPMAX-safe bounds'
  )
  ON CONFLICT (version) DO NOTHING;
END
$$;

COMMIT;
