"use client";
import { useMemo, useRef, useState } from "react";
import JSZip from "jszip";
import { SAMPLE_FILES, reportSarif, reportText, type Finding, type InputFile, type ProjectIndex } from "@/lib/engine";

const TEXT_EXT = /\.(go|py|ts|tsx|js|jsx|java|rs|c|h|cpp|cs|rb|php|sh|ya?ml|json|toml|md|txt|sql|ini|cfg|conf|mod|sum)$/i;
function download(name: string, content: string, type = "text/plain") {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([content], { type })); a.download = name; a.click();
  URL.revokeObjectURL(a.href);
}
export default function Page() {
  const [name, setName] = useState("projeto-open-source");
  const [scope, setScope] = useState("Análise defensiva de código aberto, divulgação responsável, sem testar sistema de terceiro.");
  const [files, setFiles] = useState<InputFile[]>([]);
  const [index, setIndex] = useState<ProjectIndex | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [progress, setProgress] = useState("");
  const [filter, setFilter] = useState("todas");
  const [selected, setSelected] = useState<Finding | null>(null);
  const [search, setSearch] = useState("");
  const [chatQ, setChatQ] = useState("Quais candidatos devo revisar primeiro e por quê?");
  const [chatA, setChatA] = useState("");
  const [dup, setDup] = useState("");
  const [patch, setPatch] = useState("");
  const [approved, setApproved] = useState(false);
  const [health, setHealth] = useState<any>(null);
  const folderRef = useRef<HTMLInputElement>(null);
  const zipRef = useRef<HTMLInputElement>(null);

  async function readFiles(list: FileList | null, isZip: boolean) {
    if (!list?.length) return;
    setProgress("Lendo arquivos no navegador…");
    const out: InputFile[] = [];
    try {
      if (isZip) {
        const zip = await JSZip.loadAsync(list[0]);
        const entries = Object.values(zip.files).filter((e) => !e.dir);
        for (const e of entries.slice(0, 2000)) {
          if (!TEXT_EXT.test(e.name) && !/dockerfile|go\.mod|requirements/i.test(e.name)) continue;
          const content = await e.async("string");
          if (content.length <= 2_000_000) out.push({ path: e.name, content });
          setProgress(`Extraindo ZIP: ${out.length} arquivos de texto…`);
        }
      } else {
        for (const f of Array.from(list).slice(0, 2000)) {
          const path = (f as any).webkitRelativePath || f.name;
          if (!TEXT_EXT.test(path) && !/dockerfile|go\.mod|requirements/i.test(path)) continue;
          if (f.size > 2_000_000) continue;
          out.push({ path, content: await f.text() });
          setProgress(`Lendo pasta: ${out.length} arquivos de texto…`);
        }
      }
      setFiles(out);
      setProgress(out.length ? `${out.length} arquivos prontos. Clique em Analisar.` : "Nenhum arquivo de texto dentro dos limites.");
    } catch (e: any) { setProgress("Erro ao ler: " + String(e?.message || e)); }
  }
  async function analyzeNow(input?: InputFile[]) {
    const use = input ?? files;
    if (!use.length) { setProgress("Importe uma pasta/ZIP ou use o projeto sintético."); return; }
    setProgress("Indexando e executando verificações defensivas…");
    const r = await fetch("/api/analyze", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ name, scope, files: use }) });
    const j = await r.json();
    if (!r.ok) { setProgress("Erro: " + (j.error || r.status)); return; }
    setIndex(j.index); setFindings(j.findings); setSelected(j.findings[0] ?? null);
    setProgress(`Concluído: ${j.index.totalFiles} arquivos, ${j.findings.length} candidatos. Rejeitados por segurança/limite: ${(j.rejected || []).length}.`);
  }
  async function checkDuplicates() {
    setDup("Consultando OSV…");
    const r = await fetch("/api/duplicates", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ dependencies: index?.dependencies ?? [] }) });
    const j = await r.json(); setDup(`${j.state} — ${j.detail || ""}`);
  }
  async function askChat() {
    setChatA("Consultando evidências da sessão…");
    const r = await fetch("/api/chat", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ question: chatQ, findings }) });
    const j = await r.json(); setChatA(j.answer || "Sem resposta.");
  }
  async function loadHealth() { const r = await fetch("/api/health"); setHealth(await r.json()); }
  const shown = useMemo(() => findings.filter((f) => filter === "todas" || f.severity === filter), [findings, filter]);
  const shownFiles = useMemo(() => (index?.files ?? []).filter((f) => f.path.toLowerCase().includes(search.toLowerCase())).slice(0, 200), [index, search]);
  const counts = useMemo(() => { const c: Record<string, number> = {}; findings.forEach((f) => (c[f.severity] = (c[f.severity] ?? 0) + 1)); return c; }, [findings]);

  return (
    <main>
      <header>
        <div className="badge">CYBERHUNTLAB · Evidence First</div>
        <h1>Open Source Security Intelligence 1.0</h1>
        <p>Análise defensiva de projetos open source pelo navegador, sem terminal. Candidatos com evidência real, antialucinação e revisão humana. Nada é publicado automaticamente.</p>
      </header>

      <section className="card">
        <h2>1 · Importar projeto</h2>
        <label>Nome do projeto<input value={name} onChange={(e) => setName(e.target.value)} /></label>
        <label>Escopo autorizado<textarea value={scope} onChange={(e) => setScope(e.target.value)} rows={2} /></label>
        <div className="row">
          <button onClick={() => folderRef.current?.click()}>Importar pasta</button>
          <button onClick={() => zipRef.current?.click()}>Importar ZIP</button>
          <button onClick={() => { setFiles(SAMPLE_FILES); setName("projeto-sintetico"); analyzeNow(SAMPLE_FILES); }}>Projeto sintético de teste</button>
          <button className="primary" onClick={() => analyzeNow()}>Analisar ({files.length} arquivos)</button>
        </div>
        <input ref={folderRef} type="file" hidden multiple {...({ webkitdirectory: "" } as any)} onChange={(e) => readFiles(e.target.files, false)} />
        <input ref={zipRef} type="file" hidden accept=".zip" onChange={(e) => readFiles(e.target.files, true)} />
        <p className="muted" role="status">{progress || "Limites: 2.000 arquivos, 2 MB por arquivo, 20 MB de texto. Binários são ignorados. ZIP slip e path traversal são rejeitados."}</p>
      </section>

      {index && (
        <>
          <section className="grid">
            <div className="stat"><strong>{index.totalFiles}</strong><span>arquivos</span></div>
            <div className="stat"><strong>{index.totalLines.toLocaleString("pt-BR")}</strong><span>linhas</span></div>
            <div className="stat"><strong>{index.functions.length}</strong><span>funções indexadas</span></div>
            <div className="stat"><strong>{findings.length}</strong><span>candidatos</span></div>
            <div className="stat"><strong>{index.commit === "UNVERIFIED" ? "UNVERIFIED" : index.commit.slice(0, 8)}</strong><span>commit</span></div>
          </section>
          <section className="card">
            <h2>2 · Estrutura do projeto</h2>
            <p><b>Linguagens:</b> {Object.entries(index.languages).map(([k, v]) => `${k}: ${v}`).join(" · ")}</p>
            <p><b>Dependências:</b> {index.dependencies.join(", ") || "nenhuma identificada"}</p>
            <p><b>Testes:</b> {index.tests.length} · <b>Configs:</b> {index.configs.length} · <b>Docs:</b> {index.docs.length} · <b>Classes/interfaces:</b> {index.classes.length}</p>
            <input placeholder="Buscar arquivo…" value={search} onChange={(e) => setSearch(e.target.value)} />
            <ul className="files">{shownFiles.map((f) => <li key={f.path}><code>{f.path}</code> <span>{f.language} · {f.lines} linhas</span></li>)}</ul>
          </section>

          <section className="card">
            <h2>3 · Observações de segurança (candidatos)</h2>
            <div className="row">
              {["todas", "P0", "P1", "P2", "P3", "P4"].map((p) => (
                <button key={p} className={filter === p ? "primary" : ""} onClick={() => setFilter(p)}>{p}{p !== "todas" && counts[p] ? ` (${counts[p]})` : ""}</button>
              ))}
              <button onClick={checkDuplicates}>Verificar duplicidades (OSV)</button>
            </div>
            {dup && <p className="muted">{dup}</p>}
            {!shown.length && <p>Nenhum candidato nesta prioridade. Isso não prova ausência de vulnerabilidade.</p>}
            <ul className="findings">
              {shown.map((f) => (
                <li key={f.id} onClick={() => setSelected(f)} className={selected?.id === f.id ? "sel" : ""}>
                  <b>[{f.id}] {f.severity}</b> {f.title} <span>{f.cwe} · confiança {f.confidence} · {f.validation}</span>
                  <code>{f.path}:{f.line}</code>
                </li>
              ))}
            </ul>
            {selected && (
              <div className="evidence">
                <h3>Evidência — {selected.id}</h3>
                <p><code>{selected.path}:{selected.line}</code> · commit {selected.commit}</p>
                <pre>{selected.snippet}</pre>
                <p>{selected.evidence}</p>
                <p className="muted">Ferramenta: {selected.tool}. Duplicidade: {selected.duplicate}. Limitações: {selected.limitations}</p>
              </div>
            )}
          </section>

          <section className="card">
            <h2>4 · Correção assistida (aprovação humana)</h2>
            <p className="muted">Cole ou escreva o diff da correção de causa raiz. A ferramenta não inventa patch nem abre PR. Testes no Sandbox: NOT RUN sem credenciais/allowlist/aprovação.</p>
            <textarea rows={6} value={patch} onChange={(e) => setPatch(e.target.value)} placeholder={"--- a/arquivo\n+++ b/arquivo\n@@ ..."} />
            <label className="check"><input type="checkbox" checked={approved} onChange={(e) => setApproved(e.target.checked)} /> Revisei humanamente e aprovo baixar este diff</label>
            <div className="row">
              <button disabled={!approved || !patch.trim()} onClick={() => download("patch.diff", patch)}>Baixar patch.diff</button>
              <button disabled={!approved || !selected} onClick={() => download("pr_description.md", `## Correção\n\nCandidato ${selected?.id}: ${selected?.title} (${selected?.cwe}) em ${selected?.path}:${selected?.line}.\n\n## Testes\nNOT RUN nesta sessão, salvo log anexado pela revisora.\n\n## Declaração de IA\nAssistência de IA na organização da análise; revisão e responsabilidade humanas (Ana Caroline Lamas, CyberHuntLab).\n`)}>Baixar descrição de PR</button>
            </div>
          </section>

          <section className="card">
            <h2>5 · Relatórios e evidências</h2>
            <div className="row">
              <button onClick={() => download("report.txt", reportText(name, index, findings, scope))}>TXT</button>
              <button onClick={() => download("report.md", "# " + reportText(name, index, findings, scope).replace(/\n/g, "\n\n"))}>Markdown</button>
              <button onClick={() => download("findings.json", JSON.stringify({ project: name, scope, index, findings }, null, 2), "application/json")}>JSON</button>
              <button onClick={() => download("report.sarif", JSON.stringify(reportSarif(name, findings), null, 2), "application/json")}>SARIF</button>
              <button onClick={() => download("evidence.json", JSON.stringify({ commit: index.commit, scope, findings: findings.map((f) => ({ id: f.id, path: f.path, line: f.line, snippet: f.snippet, validation: f.validation, duplicate: f.duplicate })) }, null, 2), "application/json")}>evidence.json</button>
            </div>
          </section>
        </>
      )}

      <section className="card">
        <h2>Chat de assistência técnica</h2>
        <p className="muted">Responde só com evidências da sessão. Com AI_API_KEY na Vercel, usa IA configurável; sem chave, modo local declarado.</p>
        <textarea rows={2} value={chatQ} onChange={(e) => setChatQ(e.target.value)} />
        <button className="primary" onClick={askChat}>Perguntar</button>
        {chatA && <pre className="answer">{chatA}</pre>}
      </section>

      <section className="card">
        <h2>Integrações e limitações honestas</h2>
        <button onClick={loadHealth}>Verificar integrações</button>
        {health && <pre className="answer">{JSON.stringify(health, null, 2)}</pre>}
        <ul>
          <li>Motor próprio de regras + indexação estrutural leve. Semgrep/CodeQL/Gosec/Trivy reais: <b>NOT RUN</b>.</li>
          <li>Go AST: módulo em <code>go-analyzer/</code> no repositório, deploy separado; a Vercel não executa esse binário arbitrário.</li>
          <li>PostgreSQL, Blob, Sandbox e IA dependem das variáveis de ambiente da sua conta; sem elas, fallback declarado.</li>
          <li>Kubernetes em escala: importe subpastas/ZIP por componente; limites acima protegem navegador e função serverless.</li>
        </ul>
      </section>
      <footer>CyberHuntLab — Evidence First. Security by Design. · Ana Caroline Lamas</footer>
    </main>
  );
}
