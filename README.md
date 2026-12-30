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
4. With `OIDC_REQUIRED_ROLES` set, a tool call of a person whose token carries none of
   these roles is refused before anything reaches Paperless (see
   [Role check](#role-check-optional)).
5. Each MCP tool checks its arguments against the declared input schema, then opens a
   short-lived `httpx` client with `X-Papaia-Remote-User: <username>` set on every request
   (and `X-Papaia-Gate: <secret>` when a gate secret is configured, see
   [Gate in front of Paperless](#gate-in-front-of-paperless-optional)).
6. Paperless-ngx enforces its full permission model (ownership, sharing, group rights,
   view vs. edit) on the incoming request.
7. 403 / 404 responses from Paperless are mapped to a `ToolError`.
8. Every call writes one `papaia.audit/1` row (see [Audit rows](#audit-rows)).
9. Optionally, the first call of a person in a session window carries the person's
   language and appearance from the platform's preference store into the person's
   Paperless settings (see [Language and appearance](#language-and-appearance-optional)).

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
  mcp_app/                 # named `mcp_app` to avoid shadowing the installed `mcp` SDK
    server.py              # FastMCP instance + Starlette app wiring (lifespan: audit delivery)
    audit.py               # papaia.audit/1 rows: standard error copy, outbox, delivery
    prefs.py               # language and appearance from the preference store
    middleware.py          # ASGI auth middleware: validate OIDC, attach claims
    operations.json        # declared operations: names, effects, input schemas
    operations.py          # declared tools: schema check before every call
    access.py              # describe_access / check_access: the caller's own rights
    roles.py               # role check of the tools (OIDC_REQUIRED_ROLES)
    personal.py            # the personal area of Mein Bereich (own TLS port)
    tools.py               # MCP tools (read + write + standard operations)

vendor/papaia-kit/         # the papaia-kit release wheel (see kit.lock), a path source of uv
kit.lock                   # version, commit and SHA-256 of the vendored kit wheel

docker/
  Dockerfile               # multi-stage uv-builder → python:3.12-slim
  docker-compose.yml       # mcp-server service
  .env.example

tests/
  conftest.py              # the app driven over MCP (JSON-RPC over HTTP), Paperless mocked
  test_auth.py             # unit tests: OIDC claims, header construction, error mapping
  test_gate.py             # gate secret: every request, rotation, missing/empty file
  test_access.py           # describe_access / check_access
  test_roles.py            # role check: persons, service accounts, every tool
  test_tools.py            # declared schemas and versions, kept parameters, error mapping
  test_search.py           # filters of search_documents, list_custom_fields
  test_tags.py             # add_tags / remove_tags
  test_retention.py        # retention check of delete_document, retention in get_document_metadata
  test_audit.py            # one row per call, outcomes, outbox, delivery, start-up
  test_prefs.py            # preference sync: mapping, window, etag, merge, failures
  test_personal.py         # personal area: who may call, counts, export, step-up, TLS
  test_kit_lock.py         # kit.lock, vendor/ and src/uv.lock name the same wheel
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
| `OIDC_REQUIRED_ROLES` | — (empty) | Realm roles of the archive, comma-separated; a person needs one of them for a tool call, see [Role check](#role-check-optional). Empty: no role check |
| `PAPERLESS_URL` | `http://paperless:8000` | Paperless-ngx base URL reachable from the server |
| `PAPERLESS_REMOTE_USER_HEADER` | `X-Papaia-Remote-User` | Wire header name forwarded to Paperless |
| `PAPERLESS_USERNAME_CLAIM` | `preferred_username` | JWT claim used as the remote-user value |
| `PAPERLESS_HTTP_TIMEOUT` | `30` | HTTP timeout for Paperless calls in seconds |
| `PAPERLESS_MAX_DOWNLOAD_BYTES` | `10485760` | Maximum response size for `download_document` |
| `PAPERLESS_MAX_UPLOAD_BYTES` | `26214400` | Largest file `upload_document` takes, 25 MiB and at most that; the limit of the request follows from it, see [Size of a request](#size-of-a-request) |
| `PAPERLESS_GATE_SECRET_FILE` | — (unset) | File with the secret of a gate in front of Paperless; when set, every Paperless request carries it in `X-Papaia-Gate` |
| `PAPERLESS_RETENTION_FIELD` | `Retain until` | Name of the Paperless custom field (data type date) holding a document's retention date, see [Retention](#retention) |
| `PAPERLESS_RETENTION_TABLE` | — (unset) | Optional YAML file mapping document type ids to retention periods in years, see [Retention](#retention) |
| `MCP_HOST` | `0.0.0.0` | Listen address |
| `MCP_PORT` | `8000` | Listen port |
| `MCP_PATH` | `/mcp` | MCP endpoint path |
| `ME_TLS_DIR` | — (unset) | Folder with `tls.crt`, `tls.key` and `generation` of the personal area, see [Personal area](#personal-area); unset: no personal area |
| `ME_PORT` | `8443` | TLS port of the personal area; must differ from `MCP_PORT` |
| `LOG_LEVEL` | `INFO` | Logging level |
| `AUDIT_STDERR` | `true` | Write every audit row to standard error as one JSON line |
| `AUDIT_URL` | — (unset) | Audit ingest, e.g. `https://papaia-audit:8443/v1/ingest`; unset: standard error only |
| `AUDIT_CERT_FILE`, `AUDIT_KEY_FILE`, `AUDIT_CA_FILE` | — | Client certificate, its key and the CA of the ingest; required with `AUDIT_URL` |
| `AUDIT_OUTBOX_FILE` | `/var/lib/paperless-mcp/audit/outbox.sqlite3` | Outbox of rows not yet acknowledged; on a persistent volume |
| `AUDIT_WRITER` | `mcp-paperless` | `writer` of the rows: the source name of the client certificate, alone or followed by `/<component>` |
| `PAPAIA_HALT_DIR` | — (unset) | Read-only mount of the core's `state/` folder; tells the outbox that the platform is being updated |
| `PREFS_URL` | — (unset) | Preference store, e.g. `http://prefs:8080`; unset: no preference sync |
| `PREFS_TOKEN_ENDPOINT` | — | Token endpoint of the realm, for the token exchange; required with `PREFS_URL` |
| `PREFS_CLIENT_ID` | `mcp-paperless` | Client that exchanges the person's token |
| `PREFS_CLIENT_KEY_FILE`, `PREFS_CLIENT_KEY_ID` | — | Private key (RSA or P-256, PEM) and its `kid` for `private_key_jwt` |
| `PREFS_CLIENT_SECRET_FILE` | — | Client secret instead of the key (fallback); exactly one of key and secret |
| `PREFS_SESSION_WINDOW` | `900` | Seconds between two syncs of one person |
| `PREFS_HTTP_TIMEOUT` | `5` | Timeout of the exchange and of the preference store, in seconds |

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
| `search_documents(query, page, page_size, ordering, correspondent, document_type, tags_all, added_after, added_before, inbox)` | `GET /api/documents/` |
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

`search_documents` is declared in version 2: next to `query`, `page`, `page_size` and
`ordering` of version 1 it takes filters, all optional and combinable with each other and
with `query`. A document is listed only when it matches every given filter, and
only when Paperless lets the caller see it.

| Parameter | Meaning | Paperless filter |
|---|---|---|
| `correspondent` | correspondent id (≥ 1) | `correspondent__id` |
| `document_type` | document type id (≥ 1) | `document_type__id` |
| `tags_all` | 1 to 100 distinct tag ids; the document carries all of them | `tags__id__all` |
| `added_after` | ISO 8601 date-time with time zone (`2026-12-01T08:30:00Z`); documents added strictly after it | `added__gt` |
| `added_before` | ISO 8601 date-time with time zone; documents added strictly before it | `added__lt` |
| `inbox` | `true`: documents carrying an inbox tag; `false`: documents carrying none | `is_in_inbox` |

The catalog holds each operation name once, so version 2 replaces version 1. A call that
uses only the parameters of version 1 is answered exactly as before.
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

`upload_document` takes a file of up to 25 MiB, see [Size of a request](#size-of-a-request),
and returns `{task_id}` (Paperless consumes the file in the background);
`add_note` returns `{id, notes}`, with the notes read again after the new one was stored
(Paperless-ngx 3.6 answers the write itself with the notes from before). When only that
read fails, the answer is no error: it adds `stored: true` and a `message` saying that the
note is stored and must not be added again, and `notes` may lack it. `note_unconfirmed`
means that Paperless did not tell whether it stored the note.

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

### Size of a request

`upload_document` takes a file of up to 25 MiB (`PAPERLESS_MAX_UPLOAD_BYTES`; the declared
input schema names the same size as Base64, so the setting only goes lower). A larger file
is refused with `file_too_large` and the limit in bytes and MiB.

A request may be as large as that file as Base64 plus 4 MiB for the JSON around it. The
larger limit is for an upload only:

- The token is checked before the body is read. Without a valid one the answer is `401`
  and nothing of the body is kept.
- Above the 4 MiB of the MCP library a request has to be one call of `upload_document`
  with the bulk in `file_base64`, from a caller the role check admits. Anything else is
  refused with `request_too_large` before the library sees it.
- A request that calls no tool (`initialize`, a listing, a notification) may have 256 KiB:
  the library keeps what opens a session as long as the session.
- At most two requests above 4 MiB are held at once, one per person. A further one waits
  up to 10 seconds and is then refused with `busy` and `Retry-After`; nothing was run,
  so the call can be repeated.
- A body that stalls for 15 seconds or takes more than 120 is refused with `timeout`.

These refusals are HTTP answers with a JSON-RPC error, given before a tool runs, so they
write no audit row:

| Status | Message begins with | Cause |
|---|---|---|
| `403` | `role_missing` | A request above 4 MiB without a required role |
| `408` | `timeout` | The body came too slowly |
| `413` | `file_too_large`, `request_too_large` | Above the limit |
| `503` | `busy` | Both places for large requests are taken |

**Memory.** Measured with Python 3.12: the idle server takes 84 MiB, one upload of 25 MiB
up to 190 MiB more, two at once 380 MiB. Ten callers with 25 MiB each brought the server
to 630 MiB. Give a container with a memory limit at least 768 MiB.

**In front of the server.** A proxy between the caller and this server must let a request
of 38 MiB pass (nginx: `client_max_body_size`, 1 MiB by default). Paperless gets the file
itself, not the Base64 text: a proxy before Paperless needs the size of the file and some
KiB.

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

### Standard operations: your own rights

`describe_access` and `check_access` answer with the rights of the person in the token,
as Paperless decides them. They return ids and rights only, never titles, names or
content. Paperless lists only what the person may see, so a document that does not exist
and one the person cannot see look the same: absent, or not allowed.
A person the gate does not admit (no role of the archive) holds no rights: both tools
answer that (`scopes` empty, every id not allowed) instead of `paperless_unknown_user`,
so a caller shows "no access" rather than an error.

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
| `file_too_large: …` | The file is larger than `PAPERLESS_MAX_UPLOAD_BYTES`; the text names the limit. |
| `role_missing: …` | `OIDC_REQUIRED_ROLES` is set and the person's token carries none of the roles; nothing was run, see [Role check](#role-check-optional). Not for `describe_access` and `check_access`, which answer with no rights. |
| `forbidden`, `not_found` | Paperless refused the request or does not show the object. |
| `paperless_unknown_user: …` | A gate in front of Paperless does not admit the user name (`403 {"error":"paperless_unknown_user"}`); the person needs a role of the archive. Not for `describe_access` and `check_access`, which answer with no rights. |
| `paperless_gate_secret_unavailable: …` | `PAPERLESS_GATE_SECRET_FILE` is set, but the file is missing, empty or malformed. |
| `paperless_gate_refused: …` | The gate did not accept this server's secret (for example a call during a rotation; repeat it). |
| `note_unconfirmed: …` | `add_note`: Paperless reported a failure while saving (also any 5xx) or its answer did not arrive; the note may be stored or not. Read `get_notes` before adding it again. |
| `unknown_tags: <ids>` | `add_tags` / `remove_tags` named tags the caller cannot see or that do not exist. |
| `retention_active: …`, `retention_invalid: …`, `retention_unverifiable: …` | `delete_document`, or an `update_document` that would end a retention earlier, refused, see [Retention](#retention). |

## Audit rows

Every tool call writes exactly one [`papaia.audit/1`](https://github.com/Fidonis/papaia-kit)
row with `role: server`, `event: operation`, `catalog_id: paperless.documents`, the
operation and its declared effect (`read`, `write`, `delete`, `check`). Each request of
the [personal area](#personal-area) with a valid token writes one row as well, with its
`data_class`.

- `allowed` when Paperless answered; `denied` when the request was refused as given
  (`role_missing`, `invalid_input`, `file_too_large`, `forbidden`, `not_found`,
  `paperless_unknown_user`, `unknown_tags`,
  `retention_active`, `retention_invalid`, `retention_unverifiable`, any other 4xx of
  Paperless except 408 and 429); `error` when the call failed (Paperless unreachable or
  5xx, `paperless_gate_secret_unavailable`, `paperless_gate_refused`, `note_unconfirmed`,
  a cancelled call).
- The identity of the token: `sub`, `azp`, `aud`, `identity_kind` (`person` with a
  session id `sid`, else `service` with `service_account`), and the token times
  `token_iat`, `token_auth_time`, `token_remaining_s`. A `sub` the format cannot hold
  is written as a `sha256:` pseudonym.
- `object_ref` `{type: document, id}` for operations on one document, `correlation_id`
  (the caller's `X-Papaia-Correlation-Id` when valid, else a new one, which is also
  passed on to Paperless) and `detail.duration_ms`.
- Never a token, a title, a note, a search text, a file name or document content.

Each row is validated against the kit's schema and then written

- to **standard error** as one JSON line (`AUDIT_STDERR=true`, the default), and
- with `AUDIT_URL` set, to the **outbox** of the kit's `FileAuditWriter`, a SQLite file
  (`AUDIT_OUTBOX_FILE`) on a persistent volume. One delivery loop sends the rows in
  order to the ingest over mutual TLS with the source's client certificate and deletes
  a row only after the ingest acknowledged it; while the ingest is unreachable the
  outbox grows and the server keeps working. A row the ingest refuses for good is set
  aside in the outbox file and a marker row without its content takes its place, so it
  does not hold back the later ones; at most three in an hour, then the outbox waits for
  the operator (`papaia-kit audit status|quarantine <file>`). While the platform is being
  updated nothing is set aside, if the server sees the update: mount the core's `state/`
  folder read-only and name it in `PAPAIA_HALT_DIR`; without it the kit logs
  `no_update_signal` once.

An audit failure is logged and never replaces the answer of the call. With `AUDIT_URL`
set, an unusable certificate, key, CA or outbox stops the start. The outbox directory is
created with mode 0700 (its parent must exist; the image provides
`/var/lib/paperless-mcp`), the file with 0600. Never delete rows from the outbox by hand:
the ingest refuses the gap.

## Personal area

Mein Bereich (papaia's `me-web`) shows what the archive keeps about the signed-in
person. While `ME_TLS_DIR` is set, the server answers it on a second port (`ME_PORT`,
default 8443) over TLS, as the personal-area contract version 1 describes:

| Route | Answer |
|---|---|
| `GET /api/v1/me/settings` | the settings groups: none |
| `GET /api/v1/me/data/summary` | per category the number of the person's objects, no content |
| `GET /api/v1/me/data/export` | the objects as one JSON object (`paperless.me-export/1`), built on every call and never stored; needs a sign-in at most 300 s old |

The categories are the documents, tags, correspondents, document types, storage paths
and OCR templates the person owns in Paperless, and the notes the person wrote on
documents the person can see. Data classes follow the add-on's declaration: documents and
notes `professional_secret`, correspondents `partner_contact`, tags, document types,
storage paths and OCR templates `internal`. OCR templates exist since Paperless-ngx 3.6;
with an older release the summary and the export leave the category out.

- **Summary.** Counts only, answered within 1.8 s (Mein Bereich waits 2 s). Documents
  are counted by Paperless (`owner__id`). Tags, correspondents, document types, storage
  paths and OCR templates have no owner filter in Paperless: their visible list is read
  page by page (`fields=id,owner`) and counted here, up to 5000 visible objects per kind.
  Paperless has no list of notes: documents are read with their notes, the most notes
  first, until the first document without notes, at most 2000 documents. A category
  that is not counted in time, exceeds these limits or that Paperless refuses the
  person is left out and logged.
- **Export.** Metadata only, never a file or its text (`content` is never asked for),
  never the permissions of an object: per document `id`, `title`, `created`, `added`,
  `modified`, `correspondent`, `document_type`, `storage_path`, `tags`,
  `archive_serial_number`, `original_file_name`, `mime_type`, `page_count`,
  `custom_fields`; per note `id`, `document`, `note`, `created`; per tag, correspondent,
  document type and storage path its name and matching settings. At most 1000 objects
  per category and 200 notes, 8 MiB and 8 s in all; a category cut short says
  `truncated: true`, one Paperless refuses says `access: false`.
- **No erasure route.** Archived documents are business records kept under the
  operator's retention rule.

Every request passes the same checks as a tool call (token signature, expiry, issuer,
audience `mcp-paperless`, `preferred_username`), but not the role check of
`OIDC_REQUIRED_ROLES`; then only a person (a token with a
session id; service accounts are refused) and only the client `papaia-me` are
admitted. Paperless is read as that person through the gate, as the tools do: the gate
admits only holders of a role of the archive (otherwise `403 forbidden`), and
Paperless' own rights decide every object. The person's account id comes from
`/api/ui_settings/`, which needs the permission "UI settings: view" (the Paperless web
interface needs it too); without it the summary and the export answer
`502 unreachable` (audit code `paperless_account_unknown`), never an empty list.

Every request with a valid token writes one audit row (operations `me_settings`,
`me_data_summary`, `me_data_export`, effect `read`, `data_class` `internal`, for the
export `professional_secret`). Answers carry `Cache-Control: no-store`; refusals are
`application/problem+json` with `status` and `code`: `401 unauthorized`,
`403 forbidden`, `403 step_up_required` with `max_age`, `404 unknown_operation`,
`405 not_allowed_now`, `502 unreachable`.

`ME_TLS_DIR` is the folder the papaia platform PKI fills for the service (`tls.crt`,
`tls.key`, `generation`), mounted read-only. The server waits for the certificate at
start, and a changed `generation` serves the renewed certificate to new connections
without a restart.

## Language and appearance (optional)

Paperless keeps its own UI settings per user. With `PREFS_URL` set, the server carries a
person's language and appearance from the platform's preference store into the person's
own Paperless settings:

1. On the first call of a person within `PREFS_SESSION_WINDOW`, the person's token is
   exchanged for the audience `papaia-prefs` (RFC 8693, through the kit's exchange
   client, which declares `papaia-prefs` as the one downstream audience of this server).
2. `GET /api/v1/preferences/me` returns `locale`, `appearance` and an `etag`. An etag
   already applied for the person ends the sync.
3. The person's `/api/ui_settings/` is read, the two values are merged in, and the whole
   object is written back as that person, so every other setting (saved views,
   dashboard) stays. Nothing is written when Paperless already shows the chosen values.

| Preference | Paperless setting |
|---|---|
| `locale: de` / `en` | `language: de-de` / `en-us` |
| `locale: browser` | language left as it is |
| `appearance: light` / `dark` | `dark_mode.use_system: false`, `dark_mode.enabled: false` / `true` |
| `appearance: system` | `dark_mode.use_system: true` |

The sync runs beside the call: it never delays or fails a tool call, runs at most once
per person at a time, skips service accounts (no `sid`), and logs fixed reasons only.
Paperless applies the language at the next page load.

The exchange needs a client that the realm and the kit's naming register allow to
exchange tokens. papaia-kit 0.4.0 registers `mcp-paperless` as a bearer-only client
without token exchange, so with `PREFS_URL` set and `PREFS_CLIENT_ID=mcp-paperless` the
server refuses to start with the kit's reason. Leave `PREFS_URL` unset until the
platform allows the exchange.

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
  on to Paperless, so the gate's audit rows carry it; a missing or invalid one is
  replaced by a new id.

Leave the variable unset when Paperless is reached directly or through your own proxy
(for example with the add-on `paperless-connect`): no gate header is sent, and the server
works on the bearer token alone as before.

### Role check (optional)

`OIDC_REQUIRED_ROLES` names the realm roles of the archive, comma-separated, for example
`paperless-user,paperless-admin`. A tool call then needs one of them in the person's
token. A call without is refused before anything reaches Paperless or the gate in front of
it, also when the Paperless account still exists, and writes one audit row (`denied`,
`role_missing`).

- The roles are read from the flat claim `roles` and, only when the token has no such
  claim, from `realm_access.roles`. A token with neither carries no role: the call is
  refused.
- The refusal is a tool result with `isError`, whose text tells the model that the person
  has no permission for the archive. The platform's error envelope (`error.v1`, code
  `PK-ACCESS-001`, class `forbidden_or_not_found`, the correlation id of the call) is in
  `_meta.error` of the result.
- `describe_access` and `check_access` answer such a person with no rights, without asking
  Paperless. `initialize` and `tools/list` need no role.
- A service account carries no such role and passes the check; whether it is admitted is
  the gate's decision. A token counts as one only when both marks hold: it has no `sid`
  claim, and its `preferred_username` is exactly `service-account-` followed by the
  token's `azp`. A person with a name like that is checked as any person.
- The [personal area](#personal-area) is not affected: it answers as without this
  setting, and a gate in front of Paperless decides there as before.

Empty, the default, checks nothing: Paperless and the gate decide alone. Keep it empty
with an identity provider that does not issue these roles (papaia with
`AUTH_PROVIDER=external_oidc`); otherwise every person is refused. A value that names no
role (`,`) stops the start. The roles count as of the token: a role taken away takes
effect with the next token.

### Token handling

- `/healthz` and `/health` are open and answer `{"status": "ok"}` (the form `healthz.v1`
  of the papaia platform kit) without any value of the configuration; every other path
  requires a valid Bearer token.
- Token claims (including `preferred_username`) are never written to logs. Request URLs
  to Paperless, which can carry a search text, are logged only with `LOG_LEVEL=DEBUG`.
- The server holds no Paperless admin credentials. A missing or invalid OIDC token
  results in a 401 before any Paperless call is made.
- The verified token is kept for the duration of the request only, for the token
  exchange of the preference sync; it is never logged or written to an audit row.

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
