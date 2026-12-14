import { NextResponse } from "next/server";
import { SANDBOX_ALLOWLIST } from "@/lib/integrations";
// Sandbox: só comandos da allowlist, só com env habilitada e aprovação humana explícita no corpo.
// Sem credenciais Vercel Sandbox nesta instância, retorna NOT IMPLEMENTED/NOT RUN, sem simular log.
export async function POST(req: Request) {
  const body = await req.json().catch(() => null);
  const command = String(body?.command || "");
  if (!SANDBOX_ALLOWLIST.includes(command)) return NextResponse.json({ state: "NOT RUN", detail: "Comando fora da allowlist. IA não gera comando livre.", allowlist: SANDBOX_ALLOWLIST }, { status: 400 });
  if (body?.humanApproved !== true) return NextResponse.json({ state: "NOT RUN", detail: "Aprovação humana explícita obrigatória." }, { status: 400 });
  if (process.env.VERCEL_SANDBOX_ENABLED !== "1") return NextResponse.json({ state: "NOT RUN", detail: "Vercel Sandbox NOT IMPLEMENTED nesta instância: defina VERCEL_SANDBOX_ENABLED=1 e credenciais do Sandbox na Vercel. Nenhum log foi simulado." });
  return NextResponse.json({ state: "NOT RUN", detail: "Sandbox habilitado por env, mas o executor @vercel/sandbox precisa ser ligado à conta da usuária; ver README. Nenhum log simulado." });
}
