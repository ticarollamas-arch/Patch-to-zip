// Persistência: PostgreSQL quando DATABASE_URL existe; senão memória do processo (declarado).
type Row = { id: string; name: string; createdAt: string; summary: unknown };
const memory: Row[] = [];
export function persistenceMode(): string { return process.env.DATABASE_URL ? "postgresql" : "memoria-local (sem DATABASE_URL)"; }
export async function saveProject(name: string, summary: unknown): Promise<Row> {
  const row: Row = { id: Math.random().toString(36).slice(2, 10), name, createdAt: new Date().toISOString(), summary };
  if (process.env.DATABASE_URL) {
    const { Pool } = await import("pg");
    const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
    try {
      await pool.query(`CREATE TABLE IF NOT EXISTS osi_projects (id text PRIMARY KEY, name text, created_at timestamptz, summary jsonb)`);
      await pool.query(`INSERT INTO osi_projects VALUES ($1,$2,$3,$4)`, [row.id, row.name, row.createdAt, JSON.stringify(summary)]);
    } finally { await pool.end(); }
  } else memory.unshift(row);
  return row;
}
export async function listProjects(): Promise<Row[]> {
  if (process.env.DATABASE_URL) {
    const { Pool } = await import("pg");
    const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
    try {
      await pool.query(`CREATE TABLE IF NOT EXISTS osi_projects (id text PRIMARY KEY, name text, created_at timestamptz, summary jsonb)`);
      const r = await pool.query(`SELECT id,name,created_at,summary FROM osi_projects ORDER BY created_at DESC LIMIT 50`);
      return r.rows.map((x: any) => ({ id: x.id, name: x.name, createdAt: new Date(x.created_at).toISOString(), summary: x.summary }));
    } finally { await pool.end(); }
  }
  return memory.slice(0, 50);
}
