-- CyberHuntLab OSI — PostgreSQL (Neon/Supabase/Vercel Postgres)
CREATE TABLE IF NOT EXISTS osi_projects (
  id text PRIMARY KEY, name text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), summary jsonb NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS osi_findings (
  id text NOT NULL, project_id text NOT NULL REFERENCES osi_projects(id) ON DELETE CASCADE,
  severity text NOT NULL, cwe text, path text NOT NULL, line int NOT NULL,
  validation text NOT NULL DEFAULT 'INCONCLUSIVE', duplicate_state text NOT NULL DEFAULT 'DUPLICATE CHECK NOT RUN',
  evidence jsonb NOT NULL DEFAULT '{}', PRIMARY KEY (project_id, id)
);
CREATE TABLE IF NOT EXISTS osi_audit (
  id bigserial PRIMARY KEY, project_id text, action text NOT NULL, detail jsonb, created_at timestamptz NOT NULL DEFAULT now()
);
