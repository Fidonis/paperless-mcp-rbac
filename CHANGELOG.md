# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Release notes are generated automatically by [release-drafter](https://github.com/release-drafter/release-drafter)
based on merged pull requests; this file mirrors the published releases.

## [Unreleased]

<!-- Updated automatically by release-drafter as PRs are merged to `main`. -->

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

[Unreleased]: https://github.com/Fidonis/paperless-mcp-rbac/compare/v0.2.2...HEAD
[0.2.2]: https://github.com/Fidonis/paperless-mcp-rbac/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/Fidonis/paperless-mcp-rbac/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Fidonis/paperless-mcp-rbac/compare/v0.1.1...v0.2.0
