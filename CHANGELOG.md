# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Release notes are generated automatically by [release-drafter](https://github.com/release-drafter/release-drafter)
based on merged pull requests; this file mirrors the published releases.

## [Unreleased]

<!-- Updated automatically by release-drafter as PRs are merged to `main`. -->

### Added
- `PAPERLESS_MAX_UPLOAD_BYTES` (default and highest value 25 MiB): the largest file
  `upload_document` takes. The limit of the request follows from it.

### Changed
- `upload_document` is declared as version 2: a file of up to 25 MiB (`file_base64`,
  `maxLength` 34952536) instead of 100 MiB. No file above some 3 MiB came through with
  the releases since 0.2.0, so no call that worked is refused. The catalog of the
  add-ons that run this server has to declare the same version and length.

### Fixed
- `upload_document` failed for files above some 3 MiB with `413 Request body too large`
  (#70): the locked `mcp` library limits a request to 4 MiB. An upload now gets the room
  its file needs; every other tool call keeps that limit, and a request that calls no
  tool may have 256 KiB. The token is checked before the
  body is read, at most two large requests are held at once, one per person, and the
  memory of an answered upload is freed at once instead of with the session. A file that
  is too large is refused with `file_too_large` and the limit.

## [0.3.1] - 2026-12-16

### Added
- Role check of the tools (#59), opt-in with `OIDC_REQUIRED_ROLES` (realm roles,
  comma-separated): a tool call of a person whose token carries none of the
  roles is refused before anything reaches Paperless, with the new error
  `role_missing`, the platform's error envelope in `_meta.error` and one audit
  row. Service accounts pass, the gate decides on them. Empty, the default,
  checks nothing; keep it empty with an identity provider that does not issue
  these roles.
- The personal area lists the OCR templates a person owns (#58), in the summary
  and the export. They exist since Paperless-ngx 3.6; with an older release the
  category is left out.

### Fixed
- `add_note` lists the new note with Paperless-ngx 3.6 (#60), which answers the
  write with the notes from before. The server reads the notes again; when only
  that fails, the answer says that the note is stored (`stored: true`) instead
  of an error.
- `add_note` no longer reports success when Paperless answers that saving
  failed. The new error `note_unconfirmed` says that the note may be stored or
  not, also after a 5xx or a missing answer, and points at `get_notes`.

## [0.3.0] - 2026-12-16

### Added
- Retention guard (#43): `delete_document` refuses while a document's retention
  period runs, and `update_document` refuses a change of `custom_fields` or
  `document_type` that would end it earlier. The date comes from the custom
  field `PAPERLESS_RETENTION_FIELD` (default `Retain until`) or, when that is
  empty, from the optional YAML table `PAPERLESS_RETENTION_TABLE` (years per
  document type). A date that cannot be told for certain refuses the deletion.
  `get_document_metadata` shows the date in `retention`.
- `add_tags` and `remove_tags` (#44) change single tags of a document;
  `update_document` with `tags` still replaces the whole list.
- Filters of `search_documents` (#45, declared as version 2): `correspondent`,
  `document_type`, `tags_all`, `added_after`, `added_before` and `inbox`. A call
  with the parameters of version 1 is answered as before. `list_custom_fields`
  lists the custom fields.
- One `papaia.audit/1` row per tool call (#42, #49): always a copy on standard
  error (`AUDIT_STDERR`), and with `AUDIT_URL` delivered to the platform's audit
  ingest through an outbox file over mutual TLS. The outbox
  (`AUDIT_OUTBOX_FILE`) needs a persistent volume at `/var/lib/paperless-mcp`.
  A row the ingest refuses for good is set aside and a marker takes its place;
  with `PAPAIA_HALT_DIR` nothing is set aside while the platform is being
  updated.
- Personal area for Mein Bereich on its own TLS port (`ME_TLS_DIR`, `ME_PORT`
  8443): settings, a summary with counts and an export of the metadata of what
  the person owns, for persons and the client `papaia-me` only.
- Language and appearance of Mein Bereich for the person's Paperless settings,
  opt-in with `PREFS_URL`. It has no effect yet: the name register of the
  platform kit grants `mcp-paperless` no token exchange.
- `/healthz` answers like `/health`.

### Changed
- `describe_access` and `check_access` answer a person without a role of the
  archive with no rights instead of `paperless_unknown_user` (#52).
- The server uses the vendored `papaia-kit` 0.4.0 (`kit.lock`,
  `vendor/papaia-kit/`).

### Security
- Raises `fastmcp` to 3.4.10 (GHSA-7xgj-8392-5q4r), `python-multipart` to 0.0.31
  (CVE-2026-53540), `opentelemetry-api` to 1.45.2 (CVE-2026-114603,
  CVE-2026-126360), `joserfc` to 1.7.6 (CVE-2026-119284) and `pydantic-settings`
  to 2.14.2 (CVE-2026-58203), each to the first fixed version.
- The image raises `login.defs` and `passwd` to exactly 1:4.17.5-0+deb13u1
  (CVE-2026-150246); the Debian archive no longer carries the version 0.2.2
  pinned.

## [0.2.2] - 2026-12-12

### Security
- The image raises `libc6` and `libc-bin` to exactly 2.41-12+deb13u6, the
  fixed glibc of Debian 13: CVE-2026-136270 (HIGH) and CVE-2026-84243,
  CVE-2026-115819, CVE-2026-121757, CVE-2026-121758, CVE-2026-124024,
  CVE-2026-100290 and CVE-2026-126765 (MEDIUM and LOW).
- The image raises `login.defs` and `passwd` to exactly 1:4.17.4-2+deb13u1
  (CVE-2026-135901, LOW).
- The pinned `python:3.12-slim` base carries 2.41-12+deb13u5 and 1:4.17.4-2,
  and no rebuilt base image exists yet. Nothing else changes: the base
  digest, the dependencies and the OpenSSL and `libzstd1` upgrades stay as
  in 0.2.1.

## [0.2.1] - 2026-12-04

### Security
- The image raises `libssl3t64`, `openssl` and `openssl-provider-legacy` to
  exactly 3.5.10-1~deb13u1 (CVE-2026-107494 and CVE-2026-124709, HIGH;
  DSA-6682-1), the fixed OpenSSL of Debian 13. The pinned `python:3.12-slim`
  base carries 3.5.9-1~deb13u1 and no rebuilt base image exists yet. Nothing
  else changes: the base digest, the dependencies and the `libzstd1` upgrade
  stay as in 0.2.0.

## [0.2.0] - 2026-11-30

### Added
- Gate secret: with `PAPERLESS_GATE_SECRET_FILE` set, every request to
  `PAPERLESS_URL` carries the secret from that file in `X-Papaia-Gate`, for a
  gate in front of Paperless such as the one of the papaia add-on `paperless`
  (`PAPERLESS_URL=http://paperless:8001`). The file is read again for every
  request, so a rotated secret applies to the next call without a restart. A
  missing, empty or malformed file is logged at start (file name only) and
  answered with the tool error `paperless_gate_secret_unavailable`; `/health`
  is unchanged. The secret never appears in a log, an error or an answer, and
  the client follows no redirects. Unset, nothing changes: no gate header, the
  bearer token alone, as for the add-on `paperless-connect`.
- `describe_access` and `check_access`, the standard operations of the catalog
  entry `paperless.documents`: the caller's own rights in Paperless on
  documents, tags and correspondents (`describe_access`, at most 500 per kind)
  and one right on up to 100 documents (`check_access`), ids and rights only.
  A document the caller cannot see is not allowed, whether it exists or not.
- `src/mcp_app/operations.json`: the 17 operations as the add-ons `paperless`
  and `paperless-connect` declare them (`exposes.v1`). `tools/list` reports
  exactly their input schemas and output schema `{type: object}`, tool
  annotations follow the declared effect and retry class, and every call is
  checked against its schema before Paperless is called (`invalid_input:
  <field>: <rule>`, without the value).
- The caller's `X-Papaia-Correlation-Id` is passed on to Paperless when it is
  well-formed.

### Changed
- A `403 {"error": "paperless_unknown_user"}` of the gate (the user name is not
  admitted) is the tool error `paperless_unknown_user` instead of `forbidden`;
  a refusal of this server's secret by the gate is `paperless_gate_refused`.
- Input outside the declared schemas is refused instead of being corrected,
  for example `page_size` above 100 (clamped before), an `ordering` that is no
  field name, or a `created` that is no date. The parameters of the 15 tools
  are unchanged.
- The image is built on `python:3.12-slim` pinned by digest (Debian 13.8) with
  `libzstd1` raised to `1.5.7+dfsg-1+deb13u1`, runs as uid/gid `999` named as
  numbers, and carries OCI labels with its version. Dependencies raised for
  known vulnerabilities: Authlib 1.9.5, PyJWT 2.15.1, anyio 4.14.2, certifi
  2026.10.23, cryptography 50.0.0, dnspython 2.9.2, joserfc 1.7.5, mcp 1.30.0,
  pyasn1 0.6.5, starlette 1.3.1.

### Fixed
- `get_notes`, `add_note` and `upload_document` failed on every call, because
  Paperless answers them with a list or a task id and a tool must answer an
  object; they now answer `{id, notes}` and `{task_id}`.
- `download_document` returned the file hex-encoded in `data_base64`; it is
  base64 now.
- Every request URL to Paperless, search texts included, was logged at
  `INFO` by the HTTP client; it is logged only with `LOG_LEVEL=DEBUG` now.
- An OIDC discovery document whose `issuer` is `null` (or not a non-empty
  string) is refused; before, `null` turned the issuer check of the token off.

[Unreleased]: https://github.com/Fidonis/paperless-mcp-rbac/compare/v0.3.1...HEAD
[0.3.1]: https://github.com/Fidonis/paperless-mcp-rbac/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Fidonis/paperless-mcp-rbac/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/Fidonis/paperless-mcp-rbac/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/Fidonis/paperless-mcp-rbac/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Fidonis/paperless-mcp-rbac/compare/v0.1.1...v0.2.0
