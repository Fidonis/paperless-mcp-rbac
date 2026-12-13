# paperless-mcp-rbac

A FastMCP server that exposes Paperless-ngx over **streamable HTTP** with
**OIDC-based authentication** (Keycloak-compatible) using **remote-user impersonation** —
Paperless enforces its own permission model per user.

Each request is forwarded to the Paperless REST API on behalf of the authenticated user:
no admin credentials, no server-side access filters.

```
┌──────────┐   OIDC Bearer   ┌─────────────────────┐   X-Papaia-Remote-User   ┌───────────────┐
│ MCP host │ ──────────────▶ │ paperless-mcp-rbac  │ ────────────────────────▶ │ Paperless-ngx │
│ (client) │                 │     (FastMCP)       │                           │               │
└──────────┘                 └─────────────────────┘                           └───────────────┘
                                       │
                                       ▼
                                   Keycloak
                               (JWKS, OIDC discovery)
```

## How it works

1. The MCP client sends a request with an OIDC access token (`Authorization: Bearer …`).
2. The `OIDCAuthMiddleware` validates the token against the OIDC provider's JWKS
   (signature, expiry, audience, issuer).
3. `preferred_username` is extracted from the validated claims. A missing or empty claim
   results in a 403.
4. Each MCP tool checks its arguments against the declared input schema, then opens a
   short-lived `httpx` client with `X-Papaia-Remote-User: <username>` set on every request
   (and `X-Papaia-Gate: <secret>` when a gate secret is configured, see
   [Gate in front of Paperless](#gate-in-front-of-paperless-optional)).
5. Paperless-ngx enforces its full permission model (ownership, sharing, group rights,
   view vs. edit) on the incoming request.
6. 403 / 404 responses from Paperless are mapped to a `ToolError`.

Paperless-ngx must be configured with `PAPERLESS_ENABLE_HTTP_REMOTE_USER=true` and
`PAPERLESS_ENABLE_HTTP_REMOTE_USER_API=true`. The reverse proxy **must** strip the
remote-user header from all external traffic — see [Security](#security).

## Layout

```
src/                       # uv project: the FastMCP server
  pyproject.toml
  uv.lock
  .venv/                   # created by `uv sync` (gitignored)
  .env                     # local config (gitignored)
  .env.example             # template for `.env`
  main.py                  # entry point (uvicorn)
  config.py                # settings (pydantic-settings, .env)
  auth/
    models.py              # OIDCClaims
    oidc.py                # JWKS-based OIDC token validator
  paperless/
    client.py              # per-request httpx.AsyncClient with remote-user (and gate) header
    gate.py                # gate secret file, read anew for every request
    api.py                 # typed REST wrappers + error mapping
    retention.py           # retention date of a document (custom field, retention table)
  audit/                   # audit rows (papaia.audit/1): format, outbox, delivery, sinks
    audit.v1.schema.json   # vendored copy of the papaia.audit/1 schema 1.4.0
    rows.py                # row validation, correlation ids, event time
    outbox.py              # outbox file with gapless source_seq (file lock, fsync)
    delivery.py            # delivery of the outbox to the papaia audit service (mTLS)
    sink.py                # AUDIT_SINK: off, stdout, file, papaia
  mcp_app/                 # named `mcp_app` to avoid shadowing the installed `mcp` SDK
    server.py              # FastMCP instance + Starlette app wiring
    middleware.py          # ASGI auth middleware: validate OIDC, attach claims
    operations.json        # declared operations: names, effects, input schemas
    operations.py          # declared tools: schema check before every call
    access.py              # describe_access / check_access: the caller's own rights
    audit_trail.py         # the audit row of a write or delete call
    tools.py               # MCP tools (read + write + standard operations)

docker/
  Dockerfile               # multi-stage uv-builder → python:3.12-slim
  docker-compose.yml       # mcp-server service
  .env.example

tests/
  conftest.py              # the app driven over MCP (JSON-RPC over HTTP), Paperless mocked
  test_auth.py             # unit tests: OIDC claims, header construction, error mapping
  test_gate.py             # gate secret: every request, rotation, missing/empty file
  test_access.py           # describe_access / check_access
  test_tools.py            # declared schemas and versions, unchanged parameters, error mapping
  test_search.py           # filters of search_documents, list_custom_fields
  test_tags.py             # add_tags / remove_tags
  test_retention.py        # retention check of delete_document, retention in get_document_metadata
  test_audit.py            # audit rows of tool calls
  test_audit_outbox.py     # audit format, outbox numbering, delivery, sinks
  fixtures/
    audit.v1.vectors.json  # test vectors of the papaia.audit/1 format
```

## Setup

### Prerequisites

- Python 3.12+
- [uv](https://docs.astral.sh/uv/) installed
- A reachable OIDC provider (e.g. Keycloak)
- A reachable Paperless-ngx instance with remote-user authentication enabled

### Install

```bash
cd src
uv sync
```

This creates `src/.venv` with all dependencies. There is no virtual environment at the
repository root.

### Configure

Copy the example env file and adjust values:

```bash
cp src/.env.example src/.env
```

The server reads `src/.env` (resolved relative to `config.py`), so keep it inside `src/`
regardless of the working directory you run from.

Important variables:

| Variable | Default | Purpose |
|---|---|---|
| `OIDC_ISSUER_URL` | — | Keycloak realm URL, e.g. `https://kc.example.com/realms/myrealm` |
| `OIDC_AUDIENCE` | `mcp-paperless` | Expected `aud` claim — must match the Keycloak audience mapper |
| `OIDC_JWKS_CACHE_TTL` | `3600` | JWKS key cache TTL in seconds |
| `PAPERLESS_URL` | `http://paperless:8000` | Paperless-ngx base URL reachable from the server |
| `PAPERLESS_REMOTE_USER_HEADER` | `X-Papaia-Remote-User` | Wire header name forwarded to Paperless |
| `PAPERLESS_USERNAME_CLAIM` | `preferred_username` | JWT claim used as the remote-user value |
| `PAPERLESS_HTTP_TIMEOUT` | `30` | HTTP timeout for Paperless calls in seconds |
| `PAPERLESS_MAX_DOWNLOAD_BYTES` | `10485760` | Maximum response size for `download_document` |
| `PAPERLESS_GATE_SECRET_FILE` | — (unset) | File with the secret of a gate in front of Paperless; when set, every Paperless request carries it in `X-Papaia-Gate` |
| `PAPERLESS_RETENTION_FIELD` | `Retain until` | Name of the Paperless custom field (data type date) holding a document's retention date, see [Retention](#retention) |
| `PAPERLESS_RETENTION_TABLE` | — (unset) | Optional YAML file mapping document type ids to retention periods in years, see [Retention](#retention) |
| `AUDIT_SINK` | `off` | Where the audit rows of write and delete calls go: `off`, `stdout`, `file` or `papaia`, see [Audit](#audit) |
| `AUDIT_OUTBOX` | — (unset) | Outbox file of the sinks `file` and `papaia` (JSON lines), on a persistent volume |
| `AUDIT_INGEST_URL` | — (unset) | Ingest endpoint of the papaia audit service (sink `papaia`, https only) |
| `AUDIT_CLIENT_DIR` | `/run/papaia/audit` | Directory with `client.crt`, `client.key` and `ca.crt` for the sink `papaia` |
| `AUDIT_SOURCE` | `mcp-paperless` | Name of this server in the rows (`writer`); for the sink `papaia` the source name of its client certificate |
| `MCP_HOST` | `0.0.0.0` | Listen address |
| `MCP_PORT` | `8000` | Listen port |
| `MCP_PATH` | `/mcp` | MCP endpoint path |
| `LOG_LEVEL` | `INFO` | Logging level |

### Run

```bash
cd src
uv run python main.py
```

### Run with Docker

```bash
cp docker/.env.example docker/.env   # then edit OIDC_ISSUER_URL and PAPERLESS_URL
docker compose -f docker/docker-compose.yml up -d
```

This builds the image from `docker/Dockerfile` and starts the `mcp-server` container
on port 8000 with a `/health` health-check (`/healthz` answers the same; it is the
path the papaia platform's `doctor` probes). Every variable is documented in
`docker/.env.example`.

## Tools

Every tool is an operation of the catalog entry `paperless.documents` that the papaia
add-ons `paperless` and `paperless-connect` declare in their manifest (`exposes:`,
schema `exposes.v1`). [`src/mcp_app/operations.json`](src/mcp_app/operations.json)
holds those declarations: `tools/list` reports exactly their input schemas (with
`additionalProperties: false`), and every call is checked against its schema before
anything is sent to Paperless. A call that does not fit is answered with
`invalid_input: <field>: <rule>`, never with the value. `null` for an optional field
counts as left out. The MCP tool annotations follow the declared effect (`read`,
`write`, `delete`, `check`) and retry class.

### Read tools

| Tool | Paperless endpoint |
|---|---|
| `search_documents(query, page, page_size, ordering, correspondent, document_type, tags_all, added_after, added_before)` | `GET /api/documents/` |
| `get_document(id)` | `GET /api/documents/{id}/` |
| `get_document_metadata(id)` | `GET /api/documents/{id}/metadata/`, plus `retention` (see [Retention](#retention)) |
| `get_document_content(id)` | `GET /api/documents/{id}/` — returns `content` field (OCR text) |
| `download_document(id)` | `GET /api/documents/{id}/download/` (size-capped) |
| `list_tags()` | `GET /api/tags/` |
| `list_correspondents()` | `GET /api/correspondents/` |
| `list_document_types()` | `GET /api/document_types/` |
| `list_custom_fields()` | `GET /api/custom_fields/` — `{count, results, truncated}`: `id`, `name` and `data_type` of each field, read page by page; `count` is the number of visible fields, at most 1000 are listed (`truncated` true when there are more) |
| `get_notes(id)` | `GET /api/documents/{id}/notes/` |

`page_size` is 1 to 100. For LLM use, prefer `get_document_content` over
`download_document` — it returns the extracted OCR text rather than the binary file.
`download_document` returns the file as `data_base64`. `get_notes` returns
`{id, notes}`.

#### Filters of `search_documents`

`search_documents` is declared in two versions. Version 1 takes `query`, `page`,
`page_size` and `ordering`; version 2 adds filters, all optional and combinable with each
other and with `query`. A document is listed only when it matches every given filter, and
only when Paperless lets the caller see it.

| Parameter | Meaning | Paperless filter |
|---|---|---|
| `correspondent` | correspondent id (≥ 1) | `correspondent__id` |
| `document_type` | document type id (≥ 1) | `document_type__id` |
| `tags_all` | 1 to 100 distinct tag ids; the document carries all of them | `tags__id__all` |
| `added_after` | ISO 8601 date-time with time zone (`2026-12-01T08:30:00Z`); documents added strictly after it | `added__gt` |
| `added_before` | ISO 8601 date-time with time zone; documents added strictly before it | `added__lt` |

The server serves version 2. A call that uses only the parameters of version 1 is
answered exactly as before, so a consumer that pinned version 1 keeps its meaning.
Invalid filter values (an id below 1, more than 100 or repeated tags, a date-time without
time zone or with an impossible date, `added_before` not after `added_after`) are refused
with `invalid_input: <field>: <rule>` before anything is sent to Paperless.

### Write tools

All write operations are permission-checked by Paperless. Insufficient rights return
a `ToolError` with the Paperless status code.

| Tool | Paperless endpoint |
|---|---|
| `upload_document(file_base64, filename, title?, correspondent?, document_type?, tags?, created?)` | `POST /api/documents/post_document/` |
| `update_document(id, title?, tags?, correspondent?, document_type?, owner?, custom_fields?)` | `PATCH /api/documents/{id}/` |
| `add_tags(id, tags)` | `POST /api/documents/bulk_edit/` (`modify_tags`) |
| `remove_tags(id, tags)` | `POST /api/documents/bulk_edit/` (`modify_tags`) |
| `delete_document(id)` | `DELETE /api/documents/{id}/` |
| `add_note(id, note)` | `POST /api/documents/{id}/notes/` |
| `create_tag(name, color?)` | `POST /api/tags/` |
| `create_correspondent(name)` | `POST /api/correspondents/` |

`delete_document` is refused with `retention_active` while the document's retention
period runs, see [Retention](#retention).

`upload_document` returns `{task_id}` (Paperless consumes the file in the background);
`add_note` returns `{id, notes}`.

`update_document` with `tags` replaces the document's **whole** tag list. To change
single tags, use `add_tags` and `remove_tags`: `tags` is a list of 1 to 100 distinct tag
ids, and only those tags change, so two calls that tag the same document at the same
time both take effect. Both are idempotent (`retry: idempotent`): adding a tag the
document carries or removing one it does not carry succeeds and changes nothing. Before
anything changes, the server checks that the caller can see and change the document
(`not_found` or `forbidden` otherwise) and can see every tag (`unknown_tags: <ids>`
otherwise); Paperless checks the rights once more. Paperless also adds the parent tags of
a nested tag and removes the child tags of a removed one. The answer is
`{id, added, removed}`, plus `task_id` when Paperless runs the change as a task
(Paperless 3). Callers confirm the right `write` with `check_access` first, as for
`update_document`. Callers confirm the delete right with `check_access`
before `delete_document` (the catalog marks it `server_and_check_access`).

### Retention

`delete_document` refuses to delete a document whose retention period runs. The check
runs in this server for every call, whoever calls and whatever the caller confirmed
before; nothing is deleted when it refuses.

The retention date of a document comes from:

1. the Paperless custom field named `PAPERLESS_RETENTION_FIELD` (default `Retain until`,
   data type date): its value is the last day the document is kept;
2. when that field is empty or the document does not carry it, the retention table
   `PAPERLESS_RETENTION_TABLE`, if one is set: the period of the document's type in whole
   years, counted from the end of the calendar year of its `created` date. A period of 10
   years keeps a document created on 2026-03-01 until 2036-12-31.

The table is a YAML file, read again for every check, so an edit applies without a
restart:

```yaml
# Retention periods per Paperless document type (id: years). Examples only;
# confirm every period for your own records.
document_types:
  12: 10   # booking records
  7: 6     # business letters
```

A file with comments only, or `document_types:` without entries, is an empty table.

A document is kept while today (UTC) is on or before its retention date; from the day
after, it can be deleted. A document without a date from the field or the table is
deleted as before. The server finds the field by its name on every check and holds no
account of its own, so it cannot check the field at start: renaming or deleting the
field in Paperless ends every retention date it holds. After a rename, set
`PAPERLESS_RETENTION_FIELD` to the new name. Whenever the date cannot be told for certain, the deletion is refused
(fail closed):

| Error | Cause |
|---|---|
| `retention_active: document <id> is kept until <date> (retention field\|table); nothing was deleted` | The retention date is today or later. |
| `retention_invalid: …` | The field value is not a date, the retention field is not of data type date, not unique or exists only with its name in another case, the document carries the retention field more than once, the table is missing, unreadable or malformed (not YAML, a key that is not a document type id or given twice, a period that is not 1 to 200 whole years), or the table applies and the document has no usable `created` date. |
| `retention_unverifiable: …` | The document carries custom fields, but Paperless does not let the caller look up custom fields, so the retention field cannot be identified. Give the account the permission to view custom fields. |

A missing, unreadable or malformed table is also logged at start (the file name and the
reason), and every deletion is refused until it is fixed.

While a retention period runs, `update_document` refuses (`retention_active`, nothing
changed) a change of `custom_fields` or `document_type` that would remove the retention
date or bring it forward: clearing or emptying the retention field, an earlier date, or
a document type with no or a shorter period. A later date is accepted. `custom_fields`
naming the same field more than once is refused with `invalid_input` before Paperless
is asked. When the current or the resulting date cannot be told for certain, the change
is refused with the `retention_invalid` / `retention_unverifiable` error as above. So
while the retention table is missing, unreadable or malformed, or for an account that
may not view custom fields (on a document carrying custom fields), every
`update_document` call that changes `custom_fields` or `document_type` is refused (fail
closed). Tags, title, owner and correspondent do not take part in the retention and are
not checked. A retention date that cannot be read (for example a malformed field value)
is corrected in Paperless itself, not through this server.

`get_document_metadata` adds `retention: {until, source, active, error}`: the effective
date (`YYYY-MM-DD` or null), where it comes from (`field` or `table`), whether
`delete_document` refuses now, and the error code when the date cannot be told (then
`active` is true). Both read only `id`, `document_type`, `created` and `custom_fields` of
the document, never its content.

This is a technical safeguard against early deletion through this server, not legal
advice. Which periods apply to which records is the operator's decision; example periods
are no warranty. Deletion in the Paperless web interface or through its API directly is
not covered, and neither is a change of the retention field or the document type made
there or by a Paperless workflow (for example a "Removal" action triggered by an update
or a tag added through this server): such a change can clear the retention field outside
this server, and a later `delete_document` then sees the date as it is. Restrict those
rights and workflows in Paperless where the retention matters.

### Audit

With `AUDIT_SINK` set, every call of a tool with effect `write` or `delete`
(`upload_document`, `update_document`, `add_tags`, `remove_tags`, `delete_document`,
`add_note`, `create_tag`, `create_correspondent`) leaves exactly one audit row, whether
it succeeds, is refused or fails. Reads and the standard operations leave none. Auditing
is off by default, so the server runs on its own without any of this.

A row has the format `papaia.audit/1` and is checked against the form `submission` of
its schema before it is written; `src/audit/audit.v1.schema.json` is a copy of version
1.4.0 of that schema from the papaia platform kit (MIT license). A row names:

- the operation, its effect, its catalog entry (`paperless.documents`) and the highest
  data class it can touch (`data_class`, from `operations.json`);
- `result`: `allowed`; `denied` when the request was refused as given (invalid input,
  `forbidden`, `not_found`, `paperless_unknown_user`, `unknown_tags`, `retention_*`,
  another 4xx answer of Paperless as `paperless_status_<status>`); or `error` when it
  failed (`paperless_unreachable`, `paperless_timeout`, a 408, 429 or 5xx answer, the
  gate secret, `cancelled` when the caller went away); `error_code` the code;
- `object_ref`: the id of the document acted on, the id of a created tag or
  correspondent, or the consumption task of an upload;
- the caller: `sub` of the token (a SHA-256 pseudonym when the format cannot hold it),
  `azp` (`unknown` when the token has none), `identity_kind` `person` when the token
  carries a session (`sid`), otherwise `service` with `service_account` = `azp`; the
  token's `iat`, `auth_time` and remaining lifetime;
- `correlation_id`: the caller's `X-Papaia-Correlation-Id` when the format accepts it,
  otherwise a new UUIDv7; Paperless receives the same id.

A row never carries a title, a note, a search text, document content, the user name or
the token.

| `AUDIT_SINK` | Rows go to |
|---|---|
| `off` | nowhere (default) |
| `stdout` | standard output, one JSON line per row (`"format":"papaia.audit/1"`), numbered per process; the server logs to standard error, so standard output carries rows only |
| `file` | the outbox `AUDIT_OUTBOX`, for a log shipper or a later delivery |
| `papaia` | the outbox `AUDIT_OUTBOX`, delivered to the papaia audit service at `AUDIT_INGEST_URL` with the client certificate in `AUDIT_CLIENT_DIR` |

The outbox is a JSON-lines file (mode 0600, directory 0700). Its rows are numbered by
`source_seq` without gaps from 1, under a file lock, so concurrent calls and several
processes sharing the file never take the same number; the counter lives next to it in
`<outbox>.seq` and keeps the numbering across restarts and after delivered rows are
removed. Keep both files on a persistent volume and never edit them.

With `file`, nothing removes rows from the outbox; it grows until it is moved away. Do
not truncate or rotate it while the server runs (`copytruncate` and similar take no
lock and can lose rows). To rotate, stop the server, move the outbox file (not
`<outbox>.seq`), and start it again: it creates a new outbox and continues the numbering
from the counter.

With `papaia`, a background thread sends the rows in order (up to 500 per request,
`application/x-ndjson`, mutual TLS) and removes only rows the service acknowledged. While
the service is unreachable or refuses, the rows stay in the outbox and are sent again
with backoff (1 to 60 seconds); a repeated row is acknowledged by the service again, not
stored twice. Failures are logged by code only, never with a row.

A configured sink that cannot work (no `AUDIT_OUTBOX`, an outbox that cannot be created
or is damaged, an ingest URL that is not https) stops the server at start. A client
directory without a usable certificate does not: the server logs it and starts, and the
rows wait in the outbox until the certificate is there, since the delivery reads it again
for every batch (on papaia, the platform hands it over at every start). When the outbox becomes unusable while the
server runs, write and delete calls are refused with `audit_unavailable` before they
change anything (this check runs before every write or delete call). A row that still
cannot be written after the call (for example a disk that filled up in between) is
logged as an error with its reason or exception class only; the answer of the call, or
its own error, stands, since a caller seeing an audit error would repeat a change that
was made.

### Standard operations: your own rights

`describe_access` and `check_access` answer with the rights of the person in the token,
as Paperless decides them. They return ids and rights only, never titles, names or
content. Paperless lists only what the person may see, so a document that does not exist
and one the person cannot see look the same: absent, or not allowed.

| Tool | Answer |
|---|---|
| `describe_access()` | `{scopes, as_of}`; one scope per kind (`document`, `tag`, `correspondent`) and set of rights: `{resource_type, ids_or_pattern, rights}` with the ids as strings. At most 500 objects per kind, the newest documents first. |
| `check_access(resources, right)` | `{results}`: for 1 to 100 document ids and one right (`read`, `write`, `delete`), one `{type: "document", id, allowed}` per asked id, in the asked order. |

The rights follow Paperless:

- `read`: Paperless lists the object for the person (model permission "view" plus
  ownership, no owner, or a view grant).
- `write`: model permission "change", and the person owns the object, it has no owner,
  or the person holds a change grant on it.
- `delete`: model permission "delete", and the person owns the object or it has no
  owner. Paperless grants no object-level delete through its interface; such a grant set
  otherwise is not reported.

A superuser holds every right on what it can see. Model permissions come from
`/api/ui_settings/`, which needs "UI settings: view"; for a person without it, `write`
and `delete` are reported as not allowed, so an answer never claims more than Paperless
would allow.

### Errors

| Message | Meaning |
|---|---|
| `invalid_input: <field>: <rule>` | The arguments do not fit the declared input schema. |
| `forbidden`, `not_found` | Paperless refused the request or does not show the object. |
| `paperless_unknown_user: …` | A gate in front of Paperless does not admit the user name (`403 {"error":"paperless_unknown_user"}`); the person needs a role of the archive. |
| `paperless_gate_secret_unavailable: …` | `PAPERLESS_GATE_SECRET_FILE` is set, but the file is missing, empty or malformed. |
| `paperless_gate_refused: …` | The gate did not accept this server's secret (for example a call during a rotation; repeat it). |
| `unknown_tags: <ids>` | `add_tags` / `remove_tags` named tags the caller cannot see or that do not exist. |
| `retention_active: …`, `retention_invalid: …`, `retention_unverifiable: …` | `delete_document`, or an `update_document` that would end a retention earlier, refused, see [Retention](#retention). |
| `audit_unavailable: …` | Auditing is on, but the outbox cannot take the row of this call; nothing was changed, see [Audit](#audit). |

## Security

### Remote-user header isolation (mandatory)

The remote-user mechanism trusts the `X-Papaia-Remote-User` header value without further
authentication. Any request reaching Paperless with this header set is treated as that
user. Two controls are required:

1. **Strip at the reverse proxy (required).** The reverse proxy (e.g. Nginx Proxy
   Manager) must strip the header from all external traffic before it reaches Paperless.
   In NPM → the Paperless proxy host → Advanced → Custom Nginx Configuration:
   ```nginx
   proxy_set_header X-Papaia-Remote-User "";
   ```
2. **Custom header name (defense in depth).** `PAPERLESS_REMOTE_USER_HEADER` defaults
   to `X-Papaia-Remote-User`. Changing it to a value not guessable by external clients
   reduces the blast radius if the reverse proxy strip is ever misconfigured.

Network isolation: the MCP server reaches Paperless directly over the internal Docker
network (`paperless:8000`). The MCP port must not be exposed to external traffic except
through the OIDC-authenticated path.

### Gate in front of Paperless (optional)

A gate can stand between this server and Paperless, so that nothing else can send the
remote-user header to Paperless. The papaia add-on `paperless` runs one: Paperless
listens on its container's loopback only, and the gate (`paperless:8001`) passes a
request only when `X-Papaia-Gate` carries the secret of one of its callers, and forwards
`X-Papaia-Remote-User` only from this server and only for a name on its list.

Point `PAPERLESS_GATE_SECRET_FILE` at the file holding this server's secret (one line of
visible ASCII characters); in the add-on the gate writes it into a volume that is mounted
read-only:

```
PAPERLESS_URL=http://paperless:8001
PAPERLESS_GATE_SECRET_FILE=/run/papaia/secrets/paperless-gate/secret
```

- Every request to `PAPERLESS_URL` carries `X-Papaia-Gate: <secret>`. The client follows
  no redirects, so the secret never leaves for another host.
- The file is read again for every request: after a rotation (`gate.sh rotate mcp` in
  the add-on) the next call already uses the new secret, without a restart.
- A missing, empty or malformed file does not stop the server: it logs a warning at
  start (the file name, never the value), `/healthz` and `/health` stay `ok`, and every tool call
  answers `paperless_gate_secret_unavailable` until the file is there.
- The secret never appears in a log line, an error or a tool answer.
- The caller's `X-Papaia-Correlation-Id` (letters, digits and `-`, at most 64) is passed
  on to Paperless, so the gate's audit rows carry it.

Leave the variable unset when Paperless is reached directly or through your own proxy
(for example with the add-on `paperless-connect`): no gate header is sent, and the server
works on the bearer token alone as before.

### Token handling

- `/healthz` and `/health` are open and answer `{"status": "ok"}` (the form `healthz.v1`
  of the papaia platform kit) without any value of the configuration; every other path
  requires a valid Bearer token.
- Token claims (including `preferred_username`) are never written to logs. Request URLs
  to Paperless, which can carry a search text, are logged only with `LOG_LEVEL=DEBUG`.
- Audit rows name the caller by the token's `sub`, never by the user name, and never
  contain the token.
- The server holds no Paperless admin credentials. A missing or invalid OIDC token
  results in a 401 before any Paperless call is made.

## Keycloak setup

Add an audience mapper to the Keycloak client whose access token LibreChat forwards to
this server:

- **Mapper type**: Audience
- **Included client audience**: `mcp-paperless`
- **Add to access token**: on

The `preferred_username` claim is included in Keycloak access tokens by default.

## Paperless setup

### Required environment variables

Set these on the Paperless-ngx container (not on this server):

| Variable | Value | Purpose |
|---|---|---|
| `PAPERLESS_ENABLE_HTTP_REMOTE_USER` | `true` | Enable remote-user authentication |
| `PAPERLESS_ENABLE_HTTP_REMOTE_USER_API` | `true` | Apply remote-user to API requests |
| `PAPERLESS_HTTP_REMOTE_USER_HEADER_NAME` | `HTTP_X_PAPAIA_REMOTE_USER` | WSGI form of the wire header `X-Papaia-Remote-User` — must match `PAPERLESS_REMOTE_USER_HEADER` on this server |
| `PAPERLESS_SOCIAL_ACCOUNT_GROUPS_SYNC` | `true` | Sync Keycloak group membership into Paperless on every OIDC login |
| `OPENID_USERNAME_CLAIM` | `preferred_username` | Ensure Paperless uses `preferred_username` as the local account username — must match what this server sends in the remote-user header |

### Username alignment

This server sets `X-Papaia-Remote-User: <preferred_username>` on every Paperless
request. Paperless looks up a local account by that exact string. For permissions
and group membership to work correctly:

- The Paperless account username must equal the Keycloak `preferred_username`.
- Both sides must use `preferred_username` as the identifier, not email or `sub`.

If the values differ, Paperless silently creates a second empty account for the
header value — no error, but no documents visible and no group rights.

### First interactive login

`PAPERLESS_SOCIAL_ACCOUNT_GROUPS_SYNC` only runs during an interactive OIDC web
login. Group membership is therefore not active on the first MCP call if the user
has never logged into the Paperless web UI. Have each user complete one interactive
Paperless login before using the MCP tools, so that Keycloak group assignments are
reflected in Paperless permissions.

## Calling from an MCP client

Pass the OIDC access token in the `Authorization` header:

```bash
TOKEN=$(curl -s -X POST \
  -d "client_id=mcp-cli" -d "username=alice" -d "password=…" \
  -d "grant_type=password" \
  https://kc.example.com/realms/myrealm/protocol/openid-connect/token | jq -r .access_token)

curl -H "Authorization: Bearer $TOKEN" \
     -H "Accept: text/event-stream" \
     http://localhost:8000/mcp
```
