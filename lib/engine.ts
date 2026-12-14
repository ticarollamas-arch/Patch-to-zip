// CyberHuntLab OSI — motor defensivo determinístico (sem IA).
// Toda observação carrega arquivo/linha/trecho reais do conteúdo importado.
// Alertas são CANDIDATOS sujeitos a revisão humana, nunca vulnerabilidade confirmada.
export type InputFile = { path: string; content: string };
export type Finding = {
  id: string; title: string; rule: string; cwe: string;
  severity: "P0" | "P1" | "P2" | "P3" | "P4" | "Informativa";
  confidence: "alta" | "media" | "baixa";
  validation: "INCONCLUSIVE" | "CANDIDATE" | "NOT RUN";
  duplicate: "DUPLICATE KNOWN" | "POSSIBLE DUPLICATE" | "PREVIOUSLY FIXED" | "NO PUBLIC MATCH FOUND" | "DUPLICATE CHECK NOT RUN";
  path: string; line: number; snippet: string; tool: string;
  evidence: string; limitations: string; commit: string;
};
export type ProjectIndex = {
  name: string; commit: string; totalFiles: number; totalLines: number;
  languages: Record<string, number>; functions: { path: string; line: number; name: string }[];
  classes: { path: string; line: number; name: string }[];
  dependencies: string[]; tests: string[]; configs: string[]; docs: string[];
  files: { path: string; lines: number; language: string }[];
};
const LANG: Record<string, string> = {
  ".go": "Go", ".py": "Python", ".ts": "TypeScript", ".tsx": "TypeScript", ".js": "JavaScript",
  ".jsx": "JavaScript", ".java": "Java", ".rs": "Rust", ".c": "C", ".h": "C", ".cpp": "C++",
  ".cs": "C#", ".rb": "Ruby", ".php": "PHP", ".sh": "Shell", ".yaml": "YAML", ".yml": "YAML",
  ".json": "JSON", ".toml": "TOML", ".md": "Markdown", ".sql": "SQL",
};
export function languageOf(path: string): string {
  const i = path.lastIndexOf(".");
  return i < 0 ? "Outro" : (LANG[path.slice(i).toLowerCase()] ?? "Outro");
}
export function isSafePath(path: string): boolean {
  if (!path || path.includes("\0")) return false;
  const p = path.replace(/\\/g, "/");
  if (p.startsWith("/") || /^[a-zA-Z]:/.test(p)) return false;
  return !p.split("/").some((s) => s === "..");
}
export function maskSecrets(text: string): string {
  return text
    .replace(/AKIA[0-9A-Z]{16}/g, "AKIA****************")
    .replace(/(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----)/g, "$1 [MASCARADO] $2")
    .replace(/((?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*["'])[^"']{4,}(["'])/gi, "$1[MASCARADO]$2")
    .replace(/gh[pousr]_[A-Za-z0-9]{20,}/g, "gh*_****************")
    .replace(/sk-[A-Za-z0-9_-]{16,}/g, "sk-****************");
}
function commitOf(files: InputFile[]): string {
  const head = files.find((f) => f.path.endsWith(".git/HEAD"));
  const m = head?.content.match(/[0-9a-f]{40}/i);
  return m ? m[0] : "UNVERIFIED";
}
const FUNC_RE = [
  /^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)/,
  /^\s*(?:export\s+)?const\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?\(/,
  /^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(/,
  /^\s*def\s+([A-Za-z_]\w*)\s*\(/,
  /^\s*(?:public|private|protected|static|final|\s)+[\w<>\[\]]+\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*\{/,
  /^\s*fn\s+([A-Za-z_]\w*)\s*\(/,
];
const CLASS_RE = /^\s*(?:export\s+)?(?:abstract\s+)?(?:class|interface|struct|type)\s+([A-Za-z_]\w*)/;
export function indexProject(name: string, files: InputFile[]): ProjectIndex {
  const idx: ProjectIndex = {
    name, commit: commitOf(files), totalFiles: files.length, totalLines: 0,
    languages: {}, functions: [], classes: [], dependencies: [], tests: [], configs: [], docs: [], files: [],
  };
  for (const f of files) {
    const lines = f.content.split("\n");
    const lang = languageOf(f.path);
    idx.totalLines += lines.length;
    idx.languages[lang] = (idx.languages[lang] ?? 0) + 1;
    idx.files.push({ path: f.path, lines: lines.length, language: lang });
    if (/(^|\/)(test|tests|__tests__|spec)(\/|_|\.)|_test\.|\.test\.|\.spec\./i.test(f.path)) idx.tests.push(f.path);
    if (/\.(ya?ml|toml|json|ini|cfg|conf)$/i.test(f.path) || /dockerfile/i.test(f.path)) idx.configs.push(f.path);
    if (/\.md$/i.test(f.path)) idx.docs.push(f.path);
    lines.forEach((line, i) => {
      for (const re of FUNC_RE) { const m = line.match(re); if (m) { idx.functions.push({ path: f.path, line: i + 1, name: m[1] }); break; } }
      const c = line.match(CLASS_RE); if (c) idx.classes.push({ path: f.path, line: i + 1, name: c[1] });
    });
    if (f.path.endsWith("package.json")) {
      try { const p = JSON.parse(f.content); idx.dependencies.push(...Object.keys({ ...(p.dependencies ?? {}), ...(p.devDependencies ?? {}) })); } catch { /* JSON inválido: registrado como config, sem inventar deps */ }
    }
    if (f.path.endsWith("go.mod")) {
      for (const m of f.content.matchAll(/^\s*(?:require\s+)?([\w.\-/]+\.[\w.\-/]+)\s+v[\w.\-+]+/gm)) idx.dependencies.push(m[1]);
    }
    if (/requirements.*\.txt$/i.test(f.path)) {
      for (const line of lines) { const m = line.match(/^\s*([A-Za-z0-9_.-]+)\s*(?:[=<>!~]=?|$)/); if (m && line.trim() && !line.startsWith("#")) idx.dependencies.push(m[1]); }
    }
  }
  idx.dependencies = [...new Set(idx.dependencies)].sort();
  return idx;
}
type Rule = { id: string; title: string; cwe: string; sev: Finding["severity"]; conf: Finding["confidence"]; re: RegExp; why: string; limit: string; testFile?: boolean };
const RULES: Rule[] = [
  { id: "CHL-SECRET-AWS", title: "Possível chave AWS exposta no código", cwe: "CWE-798", sev: "P1", conf: "alta", re: /AKIA[0-9A-Z]{16}/, why: "Padrão de access key id da AWS em texto claro (valor mascarado).", limit: "Pode ser exemplo/documentação; confirmar se a credencial é real e revogar se for." },
  { id: "CHL-SECRET-PRIVKEY", title: "Chave privada embutida no repositório", cwe: "CWE-321", sev: "P1", conf: "alta", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, why: "Bloco de chave privada presente no conteúdo importado (mascarado).", limit: "Pode ser fixture de teste; revisão humana obrigatória." },
  { id: "CHL-SECRET-GENERIC", title: "Segredo literal em atribuição", cwe: "CWE-798", sev: "P2", conf: "media", re: /(?:password|passwd|secret|api[_-]?key)\s*[:=]\s*["'][^"'\s]{8,}["']/i, why: "Atribuição de segredo literal (valor mascarado).", limit: "Pode ser placeholder; não confirmado como credencial válida." },
  { id: "CHL-TLS-VERIFY-OFF", title: "Verificação TLS desativada", cwe: "CWE-295", sev: "P2", conf: "alta", re: /verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0/, why: "Cliente aceita certificado inválido, expondo a MITM.", limit: "Contexto pode ser teste local; confirmar uso em produção." },
  { id: "CHL-DEBUG-ON", title: "Modo debug possivelmente ativo", cwe: "CWE-489", sev: "P3", conf: "media", re: /DEBUG\s*=\s*True|debug\s*:\s*true|app\.run\([^)]*debug\s*=\s*True/, why: "Debug expõe stack traces e, em alguns frameworks, console interativo.", limit: "Pode ser configuração de desenvolvimento." },
  { id: "CHL-CORS-STAR", title: "CORS permissivo com origem curinga", cwe: "CWE-942", sev: "P3", conf: "media", re: /Access-Control-Allow-Origin["']?\s*[:=]\s*["']\*["']|cors\(\s*\{\s*origin\s*:\s*["']\*["']/, why: "Qualquer origem pode ler respostas da API no navegador.", limit: "API pública sem credenciais pode ser intencional." },
  { id: "CHL-EVAL", title: "Execução dinâmica de código (eval/exec)", cwe: "CWE-95", sev: "P2", conf: "media", re: /\beval\s*\(|\bexec\s*\(|new Function\s*\(/, why: "Sink de execução dinâmica; risco depende da origem do dado.", limit: "Sem prova de dado não confiável alcançando o sink: INCONCLUSIVE." },
  { id: "CHL-SHELL-TRUE", title: "Comando de shell com interpolação", cwe: "CWE-78", sev: "P2", conf: "media", re: /shell\s*=\s*True|execSync\s*\(\s*`|child_process\.exec\s*\(\s*[^"')]*\+/, why: "Shell com string montada pode permitir injeção de comando.", limit: "Sem rastrear a origem do dado, é candidato, não confirmação." },
  { id: "CHL-DESERIALIZE", title: "Desserialização insegura", cwe: "CWE-502", sev: "P2", conf: "media", re: /pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)|unserialize\s*\(|ObjectInputStream/, why: "Desserializar dado não confiável pode levar a execução de código.", limit: "Depende de o dado vir de fonte não confiável." },
  { id: "CHL-SQL-CONCAT", title: "SQL montado por concatenação", cwe: "CWE-89", sev: "P2", conf: "media", re: /(?:SELECT|INSERT|UPDATE|DELETE)[^"'\n]*["']\s*\+|f["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*\{/i, why: "Consulta SQL com concatenação/interpolação sugere risco de injeção.", limit: "Heurística textual; confirmar parametrização e origem do dado." },
  { id: "CHL-CHMOD-777", title: "Permissão ampla 777", cwe: "CWE-732", sev: "P3", conf: "alta", re: /chmod\s+(?:-R\s+)?777|0o?777\b/, why: "Permissão de escrita para todos amplia superfície local.", limit: "Pode ser script de build descartável." },
  { id: "CHL-CURL-PIPE-SH", title: "Download executado direto no shell", cwe: "CWE-494", sev: "P2", conf: "alta", re: /curl[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b|wget[^|\n]*\|\s*(?:ba)?sh\b/, why: "Código remoto executado sem verificação de integridade.", limit: "Comum em instaladores; avaliar fonte e pin de versão." },
  { id: "CHL-GHA-PRT", title: "GitHub Actions pull_request_target com checkout", cwe: "CWE-829", sev: "P2", conf: "media", re: /pull_request_target/, why: "Workflow com privilégios do repo base pode executar código de fork se fizer checkout do head.", limit: "Confirmar se há checkout/execução do código do PR." },
  { id: "CHL-GHA-WRITEALL", title: "GitHub Actions permissions write-all", cwe: "CWE-732", sev: "P3", conf: "alta", re: /permissions\s*:\s*write-all/, why: "Token do workflow com escrita total viola menor privilégio.", limit: "Avaliar necessidade real do job." },
  { id: "CHL-WEAK-HASH", title: "Hash fraco (MD5/SHA1) em contexto sensível", cwe: "CWE-327", sev: "P3", conf: "baixa", re: /\bmd5\s*\(|\bsha1\s*\(|createHash\(\s*["'](?:md5|sha1)["']/, why: "MD5/SHA1 não servem para senha nem integridade adversarial.", limit: "Uso para cache/checksum não sensível pode ser aceitável." },
  { id: "CHL-RANDOM-TOKEN", title: "Aleatoriedade fraca possivelmente em token", cwe: "CWE-338", sev: "P3", conf: "baixa", re: /Math\.random\(\)[^;\n]*(?:token|session|password|secret)|(?:token|session)[^;\n]*Math\.random\(\)/i, why: "Math.random é previsível para segredos.", limit: "Heurística; confirmar finalidade do valor." },
];
export function analyze(name: string, files: InputFile[]): { index: ProjectIndex; findings: Finding[] } {
  const safe = files.filter((f) => isSafePath(f.path));
  const index = indexProject(name, safe);
  const findings: Finding[] = [];
  let n = 0;
  for (const f of safe) {
    const isTest = /(^|\/)(test|tests|__tests__|spec)(\/|_|\.)|_test\.|\.test\.|\.spec\.|fixture|example/i.test(f.path);
    f.content.split("\n").forEach((line, i) => {
      for (const r of RULES) {
        if (r.re.test(line)) {
          findings.push({
            id: `F-${String(++n).padStart(3, "0")}`, title: r.title, rule: r.id, cwe: r.cwe,
            severity: isTest && (r.sev === "P1" || r.sev === "P2") ? "P3" : r.sev,
            confidence: isTest ? "baixa" : r.conf, validation: "INCONCLUSIVE",
            duplicate: "DUPLICATE CHECK NOT RUN", path: f.path, line: i + 1,
            snippet: maskSecrets(line.trim().slice(0, 240)),
            tool: "CyberHuntLab regras próprias (Semgrep-like, não é Semgrep/CodeQL)",
            evidence: r.why, limitations: (isTest ? "Arquivo de teste/exemplo: severidade rebaixada. " : "") + r.limit,
            commit: index.commit,
          });
        }
      }
    });
  }
  const order = { P0: 0, P1: 1, P2: 2, P3: 3, P4: 4, Informativa: 5 } as const;
  findings.sort((a, b) => order[a.severity] - order[b.severity]);
  return { index, findings };
}
export function reportText(name: string, index: ProjectIndex, findings: Finding[], scope: string): string {
  const lines = [
    `CYBERHUNTLAB — OPEN SOURCE SECURITY INTELLIGENCE 1.0`,
    `Projeto: ${name}`, `Commit analisado: ${index.commit}`, `Escopo autorizado declarado: ${scope || "NÃO DECLARADO"}`,
    `Arquivos: ${index.totalFiles} · Linhas: ${index.totalLines} · Funções indexadas: ${index.functions.length} · Testes: ${index.tests.length}`,
    `Linguagens: ${Object.entries(index.languages).map(([k, v]) => `${k}=${v}`).join(", ")}`,
    ``, `OBSERVAÇÕES (candidatos, revisão humana obrigatória): ${findings.length}`,
  ];
  for (const f of findings) {
    lines.push(``, `[${f.id}] ${f.severity} · ${f.title} · ${f.cwe}`,
      `  Evidência: ${f.path}:${f.line} — ${f.snippet}`,
      `  Confiança: ${f.confidence} · Validação: ${f.validation} · Duplicidade: ${f.duplicate}`,
      `  Ferramenta: ${f.tool}`, `  Justificativa: ${f.evidence}`, `  Limitações: ${f.limitations}`);
  }
  lines.push(``, `LIMITAÇÕES DA ANÁLISE`,
    `- Regras próprias textuais/AST leve; Semgrep/CodeQL/Gosec reais: NOT RUN nesta sessão.`,
    `- Nenhum teste do projeto foi executado: NOT RUN, salvo registro explícito em contrário.`,
    `- Ausência de correspondência pública não comprova ineditismo.`,
    `- Nada foi publicado automaticamente.`, ``, `CyberHuntLab — Evidence First. Security by Design.`);
  return lines.join("\n");
}
export function reportSarif(name: string, findings: Finding[]): object {
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0",
    runs: [{
      tool: { driver: { name: "CyberHuntLab OSI", version: "1.0.0", informationUri: "https://cyberhuntlab.com.br",
        rules: [...new Map(findings.map((f) => [f.rule, f])).values()].map((f) => ({ id: f.rule, name: f.title, shortDescription: { text: f.title }, properties: { cwe: f.cwe } })) } },
      results: findings.map((f) => ({
        ruleId: f.rule, level: f.severity === "P1" || f.severity === "P0" ? "error" : f.severity === "P2" ? "warning" : "note",
        message: { text: `${f.title} (${f.cwe}) — candidato ${f.validation}, confiança ${f.confidence}` },
        locations: [{ physicalLocation: { artifactLocation: { uri: f.path }, region: { startLine: f.line, snippet: { text: f.snippet } } } }],
      })),
      properties: { project: name },
    }],
  };
}
export const SAMPLE_FILES: InputFile[] = [
  { path: "src/app.py", content: "import requests, pickle\nDEBUG = True\ndef load(data):\n    return pickle.loads(data)\ndef fetch(url):\n    return requests.get(url, verify=False)\n" },
  { path: "src/util.ts", content: "export function greet(name: string) { return 'ola ' + name; }\nexport const token = Math.random().toString(36);\n" },
  { path: "tests/test_app.py", content: "def test_load():\n    assert True\n" },
  { path: "package.json", content: JSON.stringify({ dependencies: { next: "^15.0.0", react: "^19.0.0" } }) },
  { path: ".github/workflows/ci.yml", content: "on: pull_request_target\npermissions: write-all\njobs:\n  build:\n    runs-on: ubuntu-latest\n" },
  { path: "README.md", content: "# Projeto sintético de demonstração\nDados fictícios para validar o motor.\n" },
];
