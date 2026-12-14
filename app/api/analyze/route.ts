import { NextResponse } from "next/server";
import { analyze, isSafePath, type InputFile } from "@/lib/engine";
import { saveProject } from "@/lib/store";
export const runtime = "nodejs";
const MAX_FILES = 2000, MAX_FILE = 2_000_000, MAX_TOTAL = 20_000_000;
export async function POST(req: Request) {
  const body = await req.json().catch(() => null);
  if (!body || !Array.isArray(body.files)) return NextResponse.json({ error: "Envie { name, scope, files: [{path, content}] }" }, { status: 400 });
  let total = 0; const files: InputFile[] = []; const rejected: string[] = [];
  for (const f of body.files.slice(0, MAX_FILES)) {
    if (typeof f?.path !== "string" || typeof f?.content !== "string") continue;
    if (!isSafePath(f.path)) { rejected.push(f.path); continue; }
    if (f.content.length > MAX_FILE) { rejected.push(f.path + " (grande demais)"); continue; }
    total += f.content.length; if (total > MAX_TOTAL) break;
    files.push({ path: f.path, content: f.content });
  }
  if (!files.length) return NextResponse.json({ error: "Nenhum arquivo de texto válido dentro dos limites.", rejected }, { status: 400 });
  const name = String(body.name || "projeto").slice(0, 120);
  const { index, findings } = analyze(name, files);
  const saved = await saveProject(name, { files: index.totalFiles, findings: findings.length, commit: index.commit }).catch(() => null);
  return NextResponse.json({ index, findings, rejected, projectId: saved?.id ?? null, scope: String(body.scope || "") });
}
