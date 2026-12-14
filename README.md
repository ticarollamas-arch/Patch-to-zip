# CyberHuntLab — Open Source Security Intelligence 1.0

Análise defensiva de projetos open source pelo navegador, sem terminal manual.
**Evidence First. Security by Design.** — Ana Caroline Lamas, CyberHuntLab.

## O que funciona de verdade nesta versão

- **Importação pelo navegador**: pasta completa (inclusive Android/desktop) ou ZIP, com
  rejeição de path traversal/ZIP slip, limites de tamanho e progresso na tela.
  TAR.GZ: NOT IMPLEMENTED nesta versão (extraia e importe a pasta, ou converta para ZIP).
- **Indexação estrutural**: linguagens, arquivos, linhas, funções/classes (AST leve/regex
  declarado), dependências (`package.json`, `go.mod`, `requirements.txt`), testes, configs e docs.
- **Verificadores defensivos próprios** (regras Semgrep-*like*, não é Semgrep): segredos
  mascarados, TLS desativado, debug, CORS curinga, eval/exec, shell com interpolação,
  desserialização, SQL concatenado, chmod 777, curl|sh, GitHub Actions perigoso, hash fraco.
- **Antialucinação**: todo candidato tem arquivo, linha, trecho real, commit ou `UNVERIFIED`,
  confiança separada da severidade, estado `INCONCLUSIVE` e duplicidade
  `DUPLICATE CHECK NOT RUN` até a consulta OSV ser executada. Nada vira "confirmado" sozinho.
- **Duplicidade**: botão consulta a base pública OSV por dependência; sem rede, declara NOT RUN.
- **Relatórios**: TXT, Markdown, JSON, SARIF e `evidence.json` para baixar.
- **Correção assistida**: editor de diff + descrição de PR com declaração de IA, atrás de
  aprovação humana. A ferramenta não inventa patch e não abre PR.
- **Chat**: responde só com evidências da sessão; com `AI_API_KEY` usa Vercel AI SDK
  (provedor OpenAI-compatível configurável), sem chave usa modo local declarado.
- **Go AST real**: `go-analyzer/` usa `go/parser` para funções/métodos/interfaces/imports,
  com teste unitário. Roda como binário/serviço separado (container/CI/VM) — a Vercel não
  executa esse binário arbitrário dentro da função Next.js.
- **PostgreSQL**: schema em `db/schema.sql`; com `DATABASE_URL`, projetos persistem no banco.
  Sem a variável, fallback em memória do processo, declarado na tela e em `/api/health`.

## Publicar na Vercel (sem terminal)

1. Descompacte o ZIP e envie os arquivos para um repositório GitHub seu
   (pode ser pelo site do GitHub: **Add file → Upload files**, mantendo as pastas).
2. Na Vercel: **Add New → Project → Import** esse repositório.
3. Framework Preset: **Next.js** (detectado). Build Command: `npm run build` (já no `vercel.json`).
4. Em **Settings → Environment Variables**, adicione as que quiser (todas opcionais):
   - `AI_API_KEY`, `AI_BASE_URL` (ex.: `https://api.meta.ai/v1`), `AI_MODEL` (ex.: `muse-spark-1.3`)
   - `DATABASE_URL` (Postgres Neon/Supabase/Vercel Postgres)
   - `BLOB_READ_WRITE_TOKEN` (Vercel Blob, para uploads grandes futuros)
   - `VERCEL_SANDBOX_ENABLED=1` (somente com Sandbox contratado/configurado na conta)
5. **Deploy** e abra o link. Funciona no navegador do Android.

Nunca cole chave de API no código, no chat ou em arquivo do repositório: só em Environment Variables.

## Rodar local (opcional)

```bash
npm install
npm test          # testes do motor
npm run typecheck
npm run build
npm run dev       # http://localhost:3000
cd go-analyzer && go test ./... && go run . /caminho/do/projeto-go
```

## Limitações explícitas — NOT IMPLEMENTED / NOT RUN

- Semgrep, CodeQL, Gosec, Govulncheck, Bandit, Trivy, Cargo Audit reais: **NOT RUN**.
  O motor usa regras próprias declaradas; integrar esses scanners exige runner próprio
  (CI/container), não função serverless comum.
- Vercel Sandbox: rota com allowlist (`npm test`, `go test ./...`, `pytest` etc.) e aprovação
  humana, mas executor ligado à conta: **NOT IMPLEMENTED** sem credenciais da usuária.
  Nenhum log de teste é simulado; sem execução, o estado é `NOT RUN`.
- Vercel Blob: variável reconhecida e status exposto; upload direto para Blob de arquivos
  gigantes: **NOT IMPLEMENTED** nesta versão (importação atual é pelo navegador com limites).
- TAR.GZ, filas assíncronas, progresso via websocket e indexação incremental persistente:
  **NOT IMPLEMENTED** (progresso atual é por etapas na interface).
- Kubernetes inteiro de uma vez excede os limites de navegador/serverless: importe por
  componente/subpasta (ex.: `pkg/kubelet`, `staging/src/k8s.io/apiserver`) ou ZIP parcial.
- Classificação P0–P4 é proposta inicial; a definitiva segue a política do projeto e revisão humana.
- Ausência de correspondência pública não comprova ineditismo.

## Segurança da própria ferramenta

Conteúdo importado é dado não confiável: instruções em comentários/docs nunca são executadas
(prompt injection tratado como texto), segredos são mascarados na evidência, caminhos
perigosos são rejeitados, comandos só pela allowlist com aprovação humana e nada é
publicado automaticamente.

## Estrutura

```
app/            UI Next.js + rotas /api (analyze, chat, duplicates, health, projects, sandbox)
lib/engine.ts   indexação + regras defensivas + relatórios (núcleo testado)
lib/store.ts    PostgreSQL com fallback memória
lib/integrations.ts  status IA/Blob/Sandbox + allowlist
go-analyzer/    AST Go real (go/parser) + teste
db/schema.sql   schema PostgreSQL
tests/          testes automatizados do motor
.github/        CI (test, typecheck, build)
```
