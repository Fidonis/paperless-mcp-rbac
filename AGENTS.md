# Developer Reference

## Project Overview

paperless-mcp-rbac is a [Model Context Protocol](https://modelcontextprotocol.io/) server that
exposes [Paperless-ngx](https://docs.paperless-ngx.com/) through OIDC per-user authentication.
Every inbound request must carry a valid Bearer token; the server validates it against the
provider's JWKS, extracts the caller's `preferred_username`, and forwards it to Paperless via
an HTTP remote-user header. Paperless then enforces its own permission model for that user.
**The server holds no admin credentials.**

Transport: FastMCP streamable-HTTP (`/mcp`). Health check: `GET /health` (auth-exempt).

---

## Architecture

```
MCP Client
  Bearer token
       │
       ▼
OIDCAuthMiddleware          ← validates token, rejects 401/403, attaches claims to scope
       │
       ▼
RequestLimitMiddleware      ← reads the body: 4 MiB, an upload more, two of them at once
       │
       ▼
FastMCP tools               ← acquire claims, open per-request Paperless client
       │
       ▼
Paperless-ngx REST API      ← receives X-Papaia-Remote-User, enforces per-user ACL
```

### Key source files

| Path | Role |
|---|---|
| `src/config.py` | Pydantic settings — all tunable knobs, read from `.env` |
| `src/main.py` | Uvicorn entry point |
| `src/auth/oidc.py` | `OIDCValidator`: JWKS caching, signature/expiry/audience/issuer checks |
| `src/auth/models.py` | `OIDCClaims` Pydantic model (`sub`, `preferred_username`, roles, the claims of the audit row) |
| `src/mcp_app/middleware.py` | `OIDCAuthMiddleware`: ASGI middleware wiring auth into every request |
| `src/mcp_app/request_limit.py` | `RequestLimitMiddleware`: the larger limit of an upload, its places and time limits; `raise_library_limit()`: the same limit in the MCP library, checked at start |
| `src/mcp_app/server.py` | `create_app()`: assembles middleware + FastMCP app |
| `src/mcp_app/tools.py` | `register_tools()`: the 20 tools, each registered as its declared operation |
| `src/mcp_app/operations.json` | The declared operations (name, version, effect, retry, input/output schema) of catalog entry `paperless.documents` |
| `src/mcp_app/operations.py` | `DeclaredTool`: reports the declared input schema and checks every call against it |
| `src/mcp_app/access.py` | `describe_access` / `check_access`: the caller's own rights (ids and rights only) |
| `src/mcp_app/roles.py` | `RoleCheck`: refuses a tool call without one of `OIDC_REQUIRED_ROLES` before Paperless is asked |
| `src/mcp_app/personal.py` | `PersonalArea`: the personal area of Mein Bereich (settings, summary, export) on its own TLS port (`ME_TLS_DIR`, `ME_PORT`) |
| `src/paperless/client.py` | `paperless_client()`: ephemeral `httpx.AsyncClient` factory (remote-user and gate header) |
| `src/paperless/gate.py` | `GateSecret`: the gate secret file, read anew for every request |
| `src/paperless/api.py` | Typed async wrappers for the Paperless REST API |
| `src/paperless/retention.py` | `RetentionPolicy`: a document's retention date (custom field, retention table); fails closed |
| `src/mcp_app/audit.py` | `AuditTrail`: one `papaia.audit/1` row per call, standard error copy, kit outbox (`FileAuditWriter`) and delivery loop |
| `src/mcp_app/prefs.py` | `PrefsSync`: language and appearance from the preference store into the person's Paperless UI settings (opt-in, `PREFS_URL`) |
| `kit.lock`, `vendor/papaia-kit/` | The vendored papaia-kit wheel with its SHA-256; a path source of `src/pyproject.toml` |

---

## Prerequisites

- **Python 3.12+**
- **[uv](https://docs.astral.sh/uv/)** package manager

---

## Development Setup

```bash
cd src
uv sync                   # resolves uv.lock → src/.venv
cp .env.example .env      # fill in OIDC_ISSUER_URL and PAPERLESS_URL at minimum
```

Run the server locally:

```bash
cd src && uv run python main.py
```

Docker:

```bash
cp docker/.env.example docker/.env   # configure
docker compose -f docker/docker-compose.yml up -d
```

---

## Testing

```bash
cd src && uv run pytest ../tests/
```

Tests are async (`pytest-asyncio`). HTTP calls are mocked with
[respx](https://github.com/lundberg/respx) — do not make real network calls in tests.
`tests/conftest.py` drives the whole app over MCP (JSON-RPC over HTTP, token check
stubbed), so a tool test goes through schema check, middleware and error mapping.

When adding a new Paperless API wrapper, add corresponding tests in `tests/` covering the
success path, 403 (forbidden), and 404 (not found).

---

## Code Style

| Tool | Command | Requirement |
|---|---|---|
| Linter | `uv run ruff check .` | must pass, no warnings |
| Type checker | `uv run mypy .` | strict mode, must pass |
| YAML | `uv run yamllint .` | must pass |

Additional rules:

- **Line endings**: LF for all `.py`, `.yml`, `.md` files (`.gitattributes` enforces this).
- **Indentation**: 4 spaces (Python), 2 spaces (YAML). No tabs outside `Makefile`s.
- **Trailing whitespace**: forbidden.
- **`# type: ignore`**: avoid. When unavoidable, include an inline comment explaining why.
- **Comments**: explain *why*, not *what*. The code says what; a comment says why it must
  be that way.

---

## Git Conventions

### Branch prefixes

```
feat/<short>        new user-facing functionality
fix/<short>         bug fix
docs/<short>        documentation only
chore/<short>       maintenance / housekeeping
ci/<short>          CI/CD configuration
refactor/<short>    refactor without behaviour change
test/<short>        tests only
```

### PR and commit titles

Titles **must** follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<optional-scope>): <subject>
```

- Subject: lowercase, imperative mood, no trailing period.
- Breaking changes: append `!` after type/scope.

Examples:

```
feat: add list_storage_paths tool
fix(auth): handle empty preferred_username claim
docs: document OIDC audience mapper requirement
feat!: require Python 3.13
```

### Merge strategy

PRs are **squash-merged**. The PR title becomes the sole commit on `main`.

- **Never** push directly to `main`.
- **Never** add `Co-Authored-By:` trailers to commits in this repository.
- **Never** force-push to `main` or `releases/*`.

---

## Security Constraints

1. **No secrets in the repository.** Use `.env` (gitignored). Only placeholder values in
   `.env.example` (`__GENERATED__`, `CHANGE_ME`).
2. **No admin credentials.** The server relies on remote-user impersonation. It must not
   store or proxy Paperless admin tokens.
3. **Header stripping.** The reverse proxy in front of this service **must** strip the
   remote-user header (default `X-Papaia-Remote-User`) from all inbound external traffic
   before it reaches the server. Document this requirement in any deployment example you add.
4. **Algorithm whitelist.** Only asymmetric algorithms are accepted:
   RS256, RS384, RS512, ES256, ES384, ES512. Never widen this list to include symmetric
   (HS\*) algorithms.
5. **No log leakage.** Token claims (`sub`, `preferred_username`, raw JWT) and the gate
   secret must never appear in log output; messages about the secret name the file only.
6. **Pre-push audit** for changes touching secrets-adjacent files:
   ```sh
   git diff --cached | grep -iE "(password|token|secret|api[_-]?key|bearer)" || true
   ```
   Review any matches; abort if they are real values.

---

## Adding a New Tool

1. The tool must first be declared: the catalog entry `paperless.documents` of the papaia
   add-ons lists every tool with its effect, retry class and input schema. Add the same
   declaration to `src/mcp_app/operations.json`; `tools/list` reports that schema and
   every call is checked against it. The catalog takes each name once: a changed input
   schema raises the operation's `version` in place, and the new version must read every
   input of the earlier one the same way. Every operation names its `data_class_max`; a
   `write`, `send`, `delete` or `check` operation also names its `resource` (`type`, and
   `id_field` unless it creates the object). Refusals use a `ToolError` whose message
   starts with a code (`<code>: …`).
2. Add a typed async wrapper in `src/paperless/api.py` (follow the existing pattern).
3. Add the tool function to `register_tools()` in `src/mcp_app/tools.py` and to its
   `tools` list; it is registered with `declared_tool()` under its declared name. Its
   parameters must accept everything the declared schema accepts.
4. Use the `client()` helper of `register_tools()` for all HTTP calls: it acts as the
   caller from `request.state.oidc_claims` and adds the gate secret when one is
   configured — do not reuse clients across requests.
5. Map 403 → `ToolError("forbidden")` and 404 → `ToolError("not_found")` (and the gate's
   `paperless_unknown_user` through `_handle_response`). Unexpected status codes should
   propagate as exceptions. A tool answers an object; wrap a list or a string.
6. Write tests covering success, 403, and 404 paths.
7. Update the tools in `README.md`.

---

## Environment Variables (quick reference)

See `src/.env.example` for the full list and descriptions.

| Variable | Default | Notes |
|---|---|---|
| `OIDC_ISSUER_URL` | — | **Required.** OIDC provider base URL (JWKS auto-discovered). |
| `OIDC_AUDIENCE` | `mcp-paperless` | Must match the token's `aud` claim. |
| `OIDC_JWKS_CACHE_TTL` | `3600` | Seconds; balances key-rotation speed vs. load. |
| `OIDC_REQUIRED_ROLES` | — (empty) | Comma-separated realm roles; a person needs one for a tool call. Empty: no role check. |
| `PAPERLESS_URL` | `http://paperless:8000` | Internal address of the Paperless-ngx instance. |
| `PAPERLESS_REMOTE_USER_HEADER` | `X-Papaia-Remote-User` | Must be stripped by the reverse proxy. |
| `PAPERLESS_USERNAME_CLAIM` | `preferred_username` | Token claim forwarded as remote user. |
| `PAPERLESS_HTTP_TIMEOUT` | `30` | Seconds per Paperless request. |
| `PAPERLESS_MAX_DOWNLOAD_BYTES` | `10485760` | 10 MiB cap on file downloads. |
| `PAPERLESS_MAX_UPLOAD_BYTES` | `26214400` | 25 MiB cap on file uploads, also the highest value; the request limit follows from it. |
| `PAPERLESS_GATE_SECRET_FILE` | — | Optional. Secret file of a gate in front of Paperless; sent as `X-Papaia-Gate`, read anew per request, never logged. |
| `PAPERLESS_RETENTION_FIELD` | `Retain until` | Custom field (date) with a document's retention date; `delete_document` refuses while it runs. Empty keeps the default. |
| `PAPERLESS_RETENTION_TABLE` | — | Optional. YAML table document type id → years from the end of the `created` year; read anew per check; malformed refuses every deletion. |
| `MCP_HOST` | `0.0.0.0` | Bind address. |
| `MCP_PORT` | `8000` | Listen port. |
| `LOG_LEVEL` | `INFO` | Python logging level. |
