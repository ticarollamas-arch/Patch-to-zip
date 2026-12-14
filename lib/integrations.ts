// Integrações Vercel/IA: tudo atrás de variável de ambiente. Sem credencial = NOT IMPLEMENTED nesta instância, declarado.
export function integrationStatus() {
  return {
    ai: process.env.AI_API_KEY ? `configurada (${process.env.AI_MODEL || "modelo padrão do provedor"})` : "NOT IMPLEMENTED nesta instância (defina AI_API_KEY, AI_BASE_URL, AI_MODEL)",
    blob: process.env.BLOB_READ_WRITE_TOKEN ? "configurado" : "NOT IMPLEMENTED nesta instância (defina BLOB_READ_WRITE_TOKEN)",
    postgres: process.env.DATABASE_URL ? "configurado" : "fallback memória local (defina DATABASE_URL)",
    sandbox: process.env.VERCEL_SANDBOX_ENABLED === "1" ? "habilitado por env, allowlist ativa" : "NOT IMPLEMENTED nesta instância (defina VERCEL_SANDBOX_ENABLED=1 e credenciais Vercel)",
    externalScanners: "Semgrep/CodeQL/Gosec/Trivy reais: NOT RUN (regras próprias no motor)",
  };
}
// Allowlist de comandos de teste que o Sandbox pode executar. IA nunca gera comando livre.
export const SANDBOX_ALLOWLIST = ["npm test", "npm run build", "go test ./...", "python -m pytest -q", "cargo test"];
