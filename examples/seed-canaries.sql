-- Run only in a dedicated staging/preview Supabase project.
-- This creates a disposable table with two test-user rows. It does not touch app tables.
-- Before running the INSERT, replace both values below with the auth.users.id UUIDs of
-- two dedicated test accounts. The placeholder values intentionally fail UUID casting.

CREATE TABLE IF NOT EXISTS public.canary_profiles (
  id uuid PRIMARY KEY,
  owner_id uuid NOT NULL,
  display_name text NOT NULL,
  role text NOT NULL DEFAULT 'member',
  is_admin boolean NOT NULL DEFAULT false,
  credits integer NOT NULL DEFAULT 0,
  updated_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE public.canary_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.canary_profiles FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.canary_profiles FROM PUBLIC, anon, authenticated;
GRANT SELECT, UPDATE ON TABLE public.canary_profiles TO authenticated;

DROP POLICY IF EXISTS canary_profiles_owner_select ON public.canary_profiles;
CREATE POLICY canary_profiles_owner_select
  ON public.canary_profiles
  AS PERMISSIVE
  FOR SELECT TO authenticated
  USING (owner_id = (SELECT auth.uid()));

DROP POLICY IF EXISTS canary_profiles_owner_update ON public.canary_profiles;
CREATE POLICY canary_profiles_owner_update
  ON public.canary_profiles
  AS PERMISSIVE
  FOR UPDATE TO authenticated
  USING (owner_id = (SELECT auth.uid()))
  WITH CHECK (owner_id = (SELECT auth.uid()));

INSERT INTO public.canary_profiles (id, owner_id, display_name)
VALUES
  ('10000000-0000-4000-8000-000000000001', 'REPLACE_WITH_USER_A_AUTH_UUID'::uuid, 'Canary User A'),
  ('10000000-0000-4000-8000-000000000002', 'REPLACE_WITH_USER_B_AUTH_UUID'::uuid, 'Canary User B')
ON CONFLICT (id) DO NOTHING;
