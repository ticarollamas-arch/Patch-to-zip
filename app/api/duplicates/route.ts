import { NextResponse } from "next/server";
// Duplicidade: consulta OSV pública por dependência quando há rede; sem rede/resultado = NOT RUN declarado.
export async function POST(req: Request) {
  const body = await req.json().catch(() => null);
  const deps: string[] = Array.isArray(body?.dependencies) ? body.dependencies.slice(0, 20) : [];
  if (!deps.length) return NextResponse.json({ state: "DUPLICATE CHECK NOT RUN", detail: "Sem dependências identificadas para consultar." });
  const results: any[] = [];
  for (const dep of deps) {
    try {
      const r = await fetch("https://api.osv.dev/v1/query", { method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ package: { name: dep } }), signal: AbortSignal.timeout(6000) });
      if (!r.ok) throw new Error("OSV " + r.status);
      const j: any = await r.json();
      results.push({ dep, vulns: (j.vulns ?? []).map((v: any) => v.id).slice(0, 5) });
    } catch (e: any) { return NextResponse.json({ state: "DUPLICATE CHECK NOT RUN", detail: `Consulta OSV indisponível: ${String(e?.message || e).slice(0, 120)}` }); }
  }
  const any = results.some((r) => r.vulns.length);
  return NextResponse.json({ state: any ? "POSSIBLE DUPLICATE" : "NO PUBLIC MATCH FOUND", results,
    detail: "Consulta OSV por nome de dependência, sem versão pinada: correspondência não prova duplicidade do finding; ausência não prova ineditismo." });
}
