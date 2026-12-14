# Amigo Secreto Natalino

Aplicação web pública em Flask + Postgres (Supabase) para organizar sorteios de Amigo Secreto sem cadastro e com entrega dos links individuais pelo WhatsApp (`wa.me`).

---

## O que é e como funciona

1. **Criar sala (`/`)**: qualquer pessoa informa o nome do evento (e, opcionalmente, valor sugerido, data da troca e local) e recebe um link exclusivo de organizador (`/o/<token>`).
2. **Cadastrar participantes (`/o/<token>`)**: o organizador informa nome e celular brasileiro (com DDD) de 3 a 50 participantes. Os números são normalizados para `55` + DDD + número e não podem se repetir na mesma sala.
3. **Sortear**: após conferir os números, o organizador dispara o sorteio. A lista fica travada e cada participante ganha um botão **Enviar no WhatsApp** com mensagem pronta e link individual (`/v/<token>`).
4. **Revelação única (`/v/<token>`)**: ao abrir o link, o participante confirma os **4 últimos dígitos do celular**, visualiza o aviso de exibição única e clica em **Revelar** para ver quem tirou — com opções de copiar o nome ou salvar um cartão natalino em PNG gerado no navegador (`<canvas>`).
5. **Acompanhamento cego**: o painel do organizador mostra apenas quem já viu (`✅`) ou ainda não viu (`⏳`), permite **Sortear de novo** (invalidando os links antigos) ou **Apagar sala agora**.

---

## Privacidade e segurança

- **Ninguém vê os pares**: nenhuma tela ou consulta do organizador acessa a tabela `pares`. Somente a rota `/v/<token>` lê o par do próprio participante após confirmar o token e os 4 últimos dígitos.
- **Links de uso único e atualização atômica**: a revelação executa `UPDATE participantes SET visto_em = ... WHERE visto_em IS NULL RETURNING id` dentro de uma transação, impedindo duas aberturas simultâneas.
- **Hashes e derivação por `HMAC-SHA256`**:
  - O token do organizador (`secrets.token_urlsafe(32)`) é armazenado no banco apenas como hash `SHA-256`.
  - O token de cada participante é derivado com `HMAC-SHA256(SECRET_KEY, sala_id:participante_id:nonce_sorteio)` em base64url, e apenas seu `SHA-256` fica salvo em `participantes.token_hash`. Um vazamento isolado do banco sem a `SECRET_KEY` não permite reconstruir os links.
  - **Sortear de novo** troca `nonce_sorteio`, refaz os pares e zera `visto_em` e tentativas, invalidando todos os links anteriores.
- **RLS sem policies**: `db/schema.sql` habilita `ROW LEVEL SECURITY` em `salas`, `participantes` e `pares` sem criar policies públicas, bloqueando acesso direto via APIs de cliente do Supabase.
- **Proteções adicionais**:
  - `SECRET_KEY` obrigatória com no mínimo 32 caracteres.
  - CSRF por sessão em todos os `POST` de navegador (cookie `HttpOnly`, `SameSite=Lax`, `Secure` configurável).
  - Rate limit em memória por IP (`ProxyFix(x_for=1, x_proto=1)`): máximo de 10 salas por hora.
  - Bloqueio de 15 minutos após 5 erros nos 4 últimos dígitos do celular.
  - Cabeçalhos `X-Robots-Tag: noindex, nofollow` e `Cache-Control: no-store` em `/o/` e `/v/`.
  - Logs de acesso do Gunicorn configurados sem path/query (`%(m)s`), para nunca registrar tokens secretos.
- **Expiração automática**: `expira_em` é `data_troca + 30 dias` (ou `criada_em + 60 dias` quando não há data). Toda leitura ignora salas expiradas, e a limpeza roda sozinha dentro do app a cada 6 h de uso.

---

## Algoritmo do sorteio (`app/sorteio.py`)

O sorteio usa **ciclo único fechado**:

1. A lista validada de `n` participantes (`3 <= n <= 50`) é embaralhada com `secrets.SystemRandom().shuffle`.
2. Os pares são ligados em anel: `p[0] -> p[1] -> ... -> p[n-1] -> p[0]`.
3. Como todos os elementos são distintos e `n >= 3`, ninguém tira a si mesmo e não existem subciclos isolados.
4. `validar(pares)` verifica antes da gravação em banco que há uma bijeção completa sem pontos fixos; qualquer inconsistência aborta sem gravar.

---

## Como rodar localmente

1. Crie e ative o ambiente virtual e instale as dependências:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -r requirements-dev.txt
   ```
2. Crie o `.env` a partir do modelo:
   ```bash
   cp .env.example .env
   ```
3. Gere uma `SECRET_KEY` longa e um `CRON_TOKEN`, e preencha `DATABASE_URL` no `.env` (mantendo `COOKIE_SECURE=false` em HTTP local):
   ```bash
   python3 -c 'import secrets; print(secrets.token_urlsafe(36))'
   ```
4. Carregue as variáveis de ambiente e aplique o schema no Postgres/Supabase:
   ```bash
   set -a && source .env && set +a
   python -m app.migrate
   ```
5. Inicie o servidor de desenvolvimento:
   ```bash
   flask --app app.app run --debug
   ```
   O endpoint de verificação responde em `GET /healthz`.

---

## Deploy no Render + Supabase

### 1. Banco no Supabase

1. Crie um projeto gratuito no Supabase.
2. Em **Connect** (barra superior), escolha a string de conexão do **Session pooler** (IPv4 compatível com o plano gratuito do Render).
   - Se a senha do banco tiver caracteres especiais (`@`, `#`, `:`, `/`, `%`, etc.), faça *percent-encoding* na senha antes de montar a `DATABASE_URL`.
3. Aplique `db/schema.sql` usando `python -m app.migrate` localmente apontando para essa `DATABASE_URL` (ou executando `db/schema.sql` no SQL Editor do Supabase).

### 2. Web Service no Render

1. Suba o repositório para o GitHub (sem o `.env`).
2. No Render, crie um novo **Web Service** conectado ao repositório (ou importe via Blueprint usando `render.yaml`).
   - Runtime: **Docker**
   - Plan: **Free**
   - Health Check Path: `/healthz`
3. Configure as variáveis de ambiente (`sync: false` no `render.yaml`):
   - `DATABASE_URL`: connection string do **Session pooler** do Supabase.
   - `SECRET_KEY`: chave aleatória com 32+ caracteres.
   - `CRON_TOKEN`: token aleatório para o job de limpeza.
   - `COOKIE_SECURE`: `true` (já definido no `render.yaml`).

> **Nota do plano gratuito**: o Render hiberna instâncias ociosas após ~15 minutos sem tráfego; a primeira requisição após hibernação pode levar ~30 segundos. Como todo o estado fica no Postgres, nenhum sorteio é perdido.

---

## Limpeza automática e rota opcional (`POST /tarefas/limpar`)

A limpeza roda sozinha dentro do app a cada 6 h de uso (em requisições normais, ignorando `/healthz` e `/static/`); a rota `POST /tarefas/limpar` é opcional.

Quando usada, a rota `POST /tarefas/limpar` remove salas com `expira_em <= now()` (em cascata para `participantes` e `pares`) e exige o cabeçalho `X-Cron-Token` igual à variável `CRON_TOKEN` (comparação em tempo constante; retorna `403` se ausente ou inválido).

---

## Testes

Os testes rodam com um repositório em memória (`MemoriaRepositorio`), sem necessidade de banco Postgres ativo:

```bash
.venv/bin/python -m pytest -v
```

Para rodar também o teste opcional de integração contra um Postgres real, defina `DATABASE_URL` no ambiente antes de executar o `pytest`.

---

## Licença

MIT — veja [LICENSE](LICENSE).

---

## English

**Amigo Secreto Natalino** is an open-source, privacy-first Secret Santa web app built with Flask, Bootstrap 5, Gunicorn, and Postgres/Supabase.

### Overview
- **Zero-account public rooms**: anyone creates an event room at `/` and receives a secret organizer URL (`/o/<token>`).
- **WhatsApp (`wa.me`) delivery**: the organizer adds 3–50 participants with Brazilian mobile numbers (`55` + DDD + number), runs the draw, and sends each person a pre-filled WhatsApp message containing their personal one-time reveal link (`/v/<token>`).
- **Single-use atomic reveal**: participants confirm the last 4 digits of their phone number (locked for 15 minutes after 5 wrong tries) and reveal their match once (`UPDATE ... WHERE visto_em IS NULL RETURNING`), with copy-name and client-side `<canvas>` PNG card export.
- **Privacy & security**: organizer views never query or display pairings; organizer tokens are stored as SHA-256 hashes; participant tokens are derived via `HMAC-SHA256(SECRET_KEY, sala_id:participante_id:nonce_sorteio)` with only their SHA-256 stored in Postgres; Row Level Security is enabled on all 3 tables with no public policies; Gunicorn access logs omit request paths.

### Local Setup & Tests
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
# Set DATABASE_URL, SECRET_KEY (>=32 chars), CRON_TOKEN, COOKIE_SECURE=false
python -m app.migrate
flask --app app.app run --debug
.venv/bin/python -m pytest -v
```

### Deployment (Render + Supabase)
1. Provision a Supabase Postgres database and copy the **Session pooler** `DATABASE_URL` (percent-encode special characters in the password). Apply `db/schema.sql` via `python -m app.migrate`.
2. Deploy on Render using `Dockerfile` / `render.yaml` (`healthCheckPath: /healthz`) and set `DATABASE_URL`, `SECRET_KEY`, and `CRON_TOKEN`.
3. Cleanup runs automatically inside the app every 6 hours of usage; the `POST /tarefas/limpar` route (with header `X-Cron-Token`) is optional.

### License
MIT License — Copyright (c) 2026 Fabio Pacheco. See [LICENSE](LICENSE).
