-- ScamShield AI: Production Supabase Authentication, Profiles, RBAC & RLS
-- Additive-only migration; preserves all existing tables and data.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Authoritative user profiles table linked 1:1 to Supabase auth.users
CREATE TABLE IF NOT EXISTS public.profiles (
    id UUID PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
    email TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'USER' CHECK (role IN ('SUPER_ADMIN', 'ADMIN', 'USER')),
    account_status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (account_status IN ('ACTIVE', 'SUSPENDED', 'PENDING')),
    auth_provider TEXT NOT NULL DEFAULT 'email',
    created_by UUID REFERENCES auth.users(id) ON DELETE SET NULL,
    last_sign_in_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now()),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

CREATE INDEX IF NOT EXISTS idx_profiles_email ON public.profiles(email);
CREATE INDEX IF NOT EXISTS idx_profiles_role_status ON public.profiles(role, account_status);
CREATE INDEX IF NOT EXISTS idx_profiles_created_at ON public.profiles(created_at DESC);

-- 2. Security-definer helper for RLS role checks without recursive policy evaluation
CREATE OR REPLACE FUNCTION public.current_user_role()
RETURNS TEXT
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT role
    FROM public.profiles
    WHERE id = auth.uid()
      AND account_status = 'ACTIVE'
    LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION public.is_admin_or_super_admin()
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT COALESCE(public.current_user_role() IN ('ADMIN', 'SUPER_ADMIN'), false);
$$;

-- 3. Automatic profile provisioning when a user is created in Supabase Auth
CREATE OR REPLACE FUNCTION public.handle_new_auth_user()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_full_name TEXT;
    v_provider TEXT;
    v_app_role TEXT;
    v_role TEXT := 'USER';
BEGIN
    v_full_name := COALESCE(
        NULLIF(TRIM(NEW.raw_user_meta_data->>'full_name'), ''),
        NULLIF(TRIM(NEW.raw_user_meta_data->>'name'), ''),
        SPLIT_PART(COALESCE(NEW.email, ''), '@', 1),
        'ScamShield User'
    );

    v_provider := COALESCE(
        NULLIF(TRIM(NEW.raw_app_meta_data->>'provider'), ''),
        'email'
    );

    -- SECURITY: Only trust server-controlled app_metadata.role (never client-writable user_metadata)
    v_app_role := UPPER(COALESCE(TRIM(NEW.raw_app_meta_data->>'role'), ''));
    IF v_app_role IN ('SUPER_ADMIN', 'ADMIN', 'USER') THEN
        v_role := v_app_role;
    ELSE
        v_role := 'USER';
    END IF;

    INSERT INTO public.profiles (
        id,
        email,
        full_name,
        role,
        account_status,
        auth_provider,
        last_sign_in_at
    )
    VALUES (
        NEW.id,
        LOWER(COALESCE(NEW.email, '')),
        v_full_name,
        v_role,
        'ACTIVE',
        v_provider,
        NEW.last_sign_in_at
    )
    ON CONFLICT (id) DO UPDATE SET
        email = EXCLUDED.email,
        full_name = CASE
            WHEN public.profiles.full_name = '' THEN EXCLUDED.full_name
            ELSE public.profiles.full_name
        END,
        auth_provider = EXCLUDED.auth_provider,
        last_sign_in_at = COALESCE(EXCLUDED.last_sign_in_at, public.profiles.last_sign_in_at),
        updated_at = timezone('utc', now());

    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created
    AFTER INSERT ON auth.users
    FOR EACH ROW
    EXECUTE FUNCTION public.handle_new_auth_user();

-- 4. Protect the last active SUPER_ADMIN from accidental deletion, demotion, or suspension
CREATE OR REPLACE FUNCTION public.protect_last_super_admin()
RETURNS TRIGGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
    v_remaining_super_admins INTEGER;
BEGIN
    IF OLD.role = 'SUPER_ADMIN' AND OLD.account_status = 'ACTIVE' THEN
        IF TG_OP = 'DELETE' OR NEW.role <> 'SUPER_ADMIN' OR NEW.account_status <> 'ACTIVE' THEN
            SELECT COUNT(*)
            INTO v_remaining_super_admins
            FROM public.profiles
            WHERE role = 'SUPER_ADMIN'
              AND account_status = 'ACTIVE'
              AND id <> OLD.id;

            IF v_remaining_super_admins = 0 THEN
                RAISE EXCEPTION 'Cannot remove, demote, or deactivate the last active SUPER_ADMIN account.';
            END IF;
        END IF;
    END IF;

    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_protect_last_super_admin ON public.profiles;
CREATE TRIGGER trg_protect_last_super_admin
    BEFORE UPDATE OR DELETE ON public.profiles
    FOR EACH ROW
    EXECUTE FUNCTION public.protect_last_super_admin();

-- 5. Prevent authenticated users from escalating their own role or status via direct PostgREST updates
CREATE OR REPLACE FUNCTION public.prevent_self_role_escalation()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
BEGIN
    IF auth.role() = 'authenticated' THEN
        IF NEW.role IS DISTINCT FROM OLD.role OR NEW.account_status IS DISTINCT FROM OLD.account_status THEN
            RAISE EXCEPTION 'Forbidden: role and account_status can only be modified by authorized server administrators.';
        END IF;
    END IF;
    NEW.updated_at := timezone('utc', now());
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_prevent_self_role_escalation ON public.profiles;
CREATE TRIGGER trg_prevent_self_role_escalation
    BEFORE UPDATE ON public.profiles
    FOR EACH ROW
    EXECUTE FUNCTION public.prevent_self_role_escalation();

-- 6. Row-Level Security (RLS) & least-privilege column grants on public.profiles
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.profiles FROM anon;
REVOKE ALL ON TABLE public.profiles FROM authenticated;
GRANT SELECT ON TABLE public.profiles TO authenticated;
GRANT UPDATE (full_name, updated_at) ON TABLE public.profiles TO authenticated;

REVOKE ALL ON FUNCTION public.current_user_role() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.current_user_role() TO authenticated;
REVOKE ALL ON FUNCTION public.is_admin_or_super_admin() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.is_admin_or_super_admin() TO authenticated;

DROP POLICY IF EXISTS profiles_select_own ON public.profiles;
CREATE POLICY profiles_select_own ON public.profiles
    FOR SELECT TO authenticated
    USING (id = auth.uid());

DROP POLICY IF EXISTS profiles_select_admin ON public.profiles;
CREATE POLICY profiles_select_admin ON public.profiles
    FOR SELECT TO authenticated
    USING (public.is_admin_or_super_admin());

DROP POLICY IF EXISTS profiles_update_own ON public.profiles;
CREATE POLICY profiles_update_own ON public.profiles
    FOR UPDATE TO authenticated
    USING (id = auth.uid())
    WITH CHECK (id = auth.uid());

-- 7. Tighten audit_events RLS: drop legacy permissive audit_own_rows and revoke direct writes
ALTER TABLE public.audit_events ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.audit_events FROM anon;
REVOKE INSERT, UPDATE, DELETE ON TABLE public.audit_events FROM authenticated;
GRANT SELECT ON TABLE public.audit_events TO authenticated;

DROP POLICY IF EXISTS audit_own_rows ON public.audit_events;
DROP POLICY IF EXISTS audit_events_admin_read ON public.audit_events;
CREATE POLICY audit_events_admin_read ON public.audit_events
    FOR SELECT TO authenticated
    USING (public.is_admin_or_super_admin());

-- 8. Tighten scam_reports RLS: prevent direct USER modification of moderation status
ALTER TABLE public.scam_reports ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.scam_reports FROM anon;
REVOKE UPDATE, DELETE ON TABLE public.scam_reports FROM authenticated;
GRANT SELECT, INSERT ON TABLE public.scam_reports TO authenticated;

DROP POLICY IF EXISTS scam_reports_own_rows ON public.scam_reports;
DROP POLICY IF EXISTS scam_reports_select_own ON public.scam_reports;
CREATE POLICY scam_reports_select_own ON public.scam_reports
    FOR SELECT TO authenticated
    USING (owner_user_id = auth.uid()::text OR public.is_admin_or_super_admin());

DROP POLICY IF EXISTS scam_reports_insert_own ON public.scam_reports;
CREATE POLICY scam_reports_insert_own ON public.scam_reports
    FOR INSERT TO authenticated
    WITH CHECK (owner_user_id = auth.uid()::text AND status = 'SUBMITTED');
