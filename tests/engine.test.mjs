import assert from "node:assert";
import { analyze, isSafePath, maskSecrets, reportSarif, reportText, SAMPLE_FILES } from "../lib/engine.ts";

let passed = 0;
const t = (name, fn) => { fn(); passed++; console.log("ok -", name); };

t("path traversal rejeitado", () => {
  assert.equal(isSafePath("../etc/passwd"), false);
  assert.equal(isSafePath("/etc/passwd"), false);
  assert.equal(isSafePath("src/app.py"), true);
});
t("segredos mascarados", () => {
  assert.ok(!maskSecrets("key = 'AKIAIOSFODNN7EXAMPLE'").includes("IOSFODNN7"));
  assert.ok(maskSecrets("password = 'supersecreto123'").includes("[MASCARADO]"));
});
t("amostra sintética gera candidatos com evidência real", () => {
  const { index, findings } = analyze("sintetico", SAMPLE_FILES);
  assert.equal(index.totalFiles, SAMPLE_FILES.length);
  assert.ok(findings.length >= 4, "esperava >=4, veio " + findings.length);
  for (const f of findings) {
    assert.ok(f.path && f.line >= 1 && f.snippet.length > 0);
    assert.equal(f.validation, "INCONCLUSIVE");
    assert.equal(f.duplicate, "DUPLICATE CHECK NOT RUN");
  }
  assert.ok(findings.some((f) => f.rule === "CHL-TLS-VERIFY-OFF"));
  assert.ok(findings.some((f) => f.rule === "CHL-GHA-PRT"));
});
t("arquivo de teste rebaixa severidade e confiança", () => {
  const { findings } = analyze("x", [{ path: "tests/test_a.py", content: "import pickle\nx = pickle.loads(b'')\n" }]);
  assert.ok(findings.length >= 1 && findings[0].confidence === "baixa");
});
t("relatório TXT e SARIF coerentes, sem inventar teste", () => {
  const { index, findings } = analyze("sintetico", SAMPLE_FILES);
  const txt = reportText("sintetico", index, findings, "escopo teste");
  assert.ok(txt.includes("NOT RUN") && txt.includes("CyberHuntLab"));
  const sarif = reportSarif("sintetico", findings);
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results.length, findings.length);
});
t("código limpo não força finding", () => {
  const { findings } = analyze("limpo", [{ path: "src/a.ts", content: "export const soma = (a: number, b: number) => a + b;\n" }]);
  assert.equal(findings.length, 0);
});
console.log(`\n${passed} testes aprovados`);
