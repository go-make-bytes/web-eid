# Changelog

Notable changes to this service, newest first, per release. This file is written for whoever
runs the service or integrates against it.

## v0.5.0

**Check before you deploy: the revocation check accepts fewer answers.** Your responder has to sign with the issuer's
key or with a certificate carrying the `OCSPSigning` usage, and its address has to answer without a redirect. Your
authorization server has to type its access tokens `at+jwt`.

### Changed

- **Refused now, accepted before**, as a failed revocation check (`502`):
  - an answer about another serial number, or naming another issuer;
  - a one-time value in the answer that is not the one sent;
  - a signer certificate sent in the answer without the `OCSPSigning` usage, or outside its validity;
  - an answer longer than 32 KiB;
  - an HTTP redirect, which is no longer followed.
  **What to do:** a responder that cannot return the one-time value as sent is listed in
  `WEBEID_OCSP_NONCE_DISABLED_URLS`. The value is now sent as a DER `OCTET STRING` (RFC 9654).
- **An answer with several entries, or from an issuer that sends its own certificate, is now read**, where it was
  refused.
- **An outcome of a card check carries its own code**, `err:webeid:<reason>` (`err:webeid:certificateNotTrusted`,
  `err:webeid:ocspRequestFailed` and so on), where it carried the status's general one (`err:request:unauthorized`,
  `err:upstream:unavailable`). A caller tells a refused card from a refused call by it. Statuses are as before.
- **While no certificate is trusted yet, no card is judged**: `/auth/login`, `/auth/validate` and `/sign/certificate`
  answer `503` `err:webeid:trustNotLoaded`, where they refused the card (`401`, or `422` for a signing certificate).
  `/readyz` now says `ready: trust bundle is empty, no card can be checked`.
- **Only access tokens typed `at+jwt` are taken from calling services**; any other type gets `401`. A signing key set
  that cannot be fetched answers `503`, where it answered `401`.
- **go-web-eid v0.20.0** (was v0.19.0), **go-authbyte v0.58.0** (was v0.54.0), **go-gdpr-audit v1.6.0** and
  **go-sec-events v1.6.0** (both were v1.5.0).

### Fixed

- **The log says why a revocation check failed**: a line `certificate revocation check failed` with the reason in words
  (a redirect, a certificate not made for the answer, another one-time value, no answer in time and so on). Before, it
  said only that it failed. The library's own words follow in `error.cause`, cut to 512 bytes of printable text,
  with every address cut to its scheme, host and path.
- **Sign-in checks reach the responder through the service's traced transport**, as signing checks did.
- **A second challenge no longer outlives the session cookie**, so a sign-in asked for late in its life finds it.
- **An access record kept in `ACCESS_AUDIT_OUTBOX_DIR` is written through to disk** before it counts as taken, so a
  power cut does not lose it.

## v0.4.1

### Security

- **A refused request is no longer written into the log.** A request the server refuses before it is routed (a space in
  its target, a header without a colon, a bad `Content-Length` and the like) was logged with its raw bytes: query,
  referrer, `Cookie` and `Authorization` included. That text now reads `[REDACTED]`.
  **What to do:** logs already written still hold it. Look for `error when reading request headers` and `contents:`,
  remove those lines or restrict who reads them, and treat tokens and cookies found there as exposed.

### Changed

- **go-platform-kit v1.20.0** (was v1.18.0).
- **The query of a request is no longer in the request log:** the access line and `url.full` carry the path alone, there
  is no `url.query`, and the referrer keeps its origin and path only. A dashboard or a search that reads a query from the
  request log finds nothing. Requests are handled as before, and traces are unchanged.
- **The start waits for secret files that are not there yet.** Every file named by a `<NAME>_FILE` variable has to exist
  and hold something before the configuration is read, for 30 seconds at most; `SECRET_FILE_WAIT` changes it and `0`
  turns it off. The variables waited for are named on standard error. A file that never comes is read as not set, as
  before, only half a minute later: a deployment that names `AUDIT_CLIENT_SECRET_FILE` and never writes it starts half a
  minute later, without recording, as before. The `health` command never waits.

## v0.4.0

### Changed

- **The pseudonym of a card holder changes once.** It is now made from the identity code in its one canonical spelling
  (`PNOLV-` and the eleven digits, without the second hyphen the certificate writes), so the services that share
  `AUDIT_SUBJECT_PSEUDONYM_KEY` name one person alike. Records and events already written keep the old pseudonym.

- **go-gdpr-audit v1.5.0.** A record of access to personal data is no longer given up while the access audit is away: it
  is sent again after a wait that grows to 5 minutes, without a maximum. One that the access audit refuses as invalid is
  set aside and logged once.
- **go-platform-kit v1.18.0.** In a logged address the values of `state`, `code`, `nonce`, `ticket`, tokens and other
  sign-in parameters read `[REDACTED]`; their names stay.
  A request's trace no longer carries the caller's address; the request log keeps it (`source.ip`).
- **The first trust sync is retried until it succeeds**, after 1 s and doubling to 1 min (never longer than
  `WEBEID_TRUST_SYNC_INTERVAL`); then the interval applies as before. A trust service that is still starting no longer
  leaves the engine refusing every card for a whole interval. One warning is logged when it starts failing and one line
  when it has succeeded.
- **`GET /readyz` says when nothing is trusted yet:** still `200`, with the body
  `ready: trust bundle is empty, every card is refused` instead of `ready`.
- **A synced bundle without a readable certificate no longer replaces the one on disk;** the sync counts as failed.
- **The card holder's identity code is no longer written to the logs.** It was the `user.id` of the security event and
  of every other log line of a successful `/auth/login` or `/auth/validate`; `user.id` is now the calling service.
- **The security event of a successful validation names the holder by a pseudonym** (`data_subjects`, the same keyed
  reference the access records use) when `AUDIT_SUBJECT_PSEUDONYM_KEY` is set, and nobody otherwise. The key is now
  read without `ACCESS_AUDIT_URL` too.
- **go-web-eid v0.19.0** (was v0.18.0).

## v0.3.0

### Changed

- **go-authbyte v0.50.0** (was v0.46.0): the proof check honours `X-Forwarded-Proto` and `X-Forwarded-Host` only from a proxy the service trusts (`REVERSE_PROXY_TRUSTED_IPS`, judged on the connection's own peer). A deployment behind a TLS-ending proxy must list that proxy there, or bound calls are refused with `invalid_dpop_proof`. golang.org/x/net v0.65.0 and golang.org/x/crypto v0.62.0. Built with Go 1.27.5.
- **Azugo v0.53.2** (was v0.50.2), with go-platform-kit v1.16.0 and go-authbyte v0.54.0. Behind a proxy, forwarded
  values (`X-Forwarded-For`, `-Host`, `-Proto`) are taken from the nearest `REVERSE_PROXY_LIMIT` proxies only
  (default 1): a deployment with more than one proxy in front must set it, and `0` now means none (it meant no limit).
  A proxy listed by address in `REVERSE_PROXY_TRUSTED_IPS` stays trusted after the client's address is read.
- **The trace span of an outgoing call is named by its method alone** (`GET`, was `HTTP GET`): a filter or dashboard
  that names the old form needs the new one.
- A request line that carries a fragment (`/path#part`) is refused with `400` before any handler runs.

## v0.2.0

The service now runs on **Go 1.27.4** and **azugo v0.50.2**. Nothing about the API or the
configuration changes.

### Changed

- **Go 1.27.4** (was 1.27.2), both in `go.mod` and as the image's default build toolchain
  (`ARG GO_VERSION` in the `Dockerfile`). Rebuild the image to pick it up.
- **Libraries:** azugo → v0.50.2 (core v0.50.1), `go-authbyte` → v0.46.0, `go-platform-kit` →
  v1.13.0, `go-sec-events` → v1.3.0, `go-gdpr-audit` → v1.2.0, `go-web-eid` → v0.16.0.
- **Request bodies are held to the framework's limit:** a body over `SERVER_MAX_REQUEST_BODY_SIZE`
  (4 MiB when unset) is refused with 413. No route of this service sets a limit of its own; its
  bodies are small.
- **Audit:** if a request body cannot be read when the audit step looks for the certificate's
  subject, the response the caller already received is unchanged, the personal-data access record
  for that request is skipped, and a warning is logged without any body content.

## v0.1.2

A security release. **The service now builds with Go 1.27.2**, and its libraries move to their Go
1.27.2 releases. Nothing about the API, the configuration or the database changes.

### Changed

- **Go 1.27.2** (was 1.27.0), both in `go.mod` and as the image's default build toolchain
  (`ARG GO_VERSION` in the `Dockerfile`). Go 1.27.2 and `golang.org/x/net` v0.60.0 fix
  vulnerabilities that this service's code reaches under 1.27.0: `govulncheck` found nine it calls,
  GO-2026-6603, -6605, -6607, -6608, -6610, -6611, -6612, -6613 and -6617, in `net/http`,
  `crypto/tls`, `net/textproto` and `golang.org/x/net`. Under the new set it finds none. **Rebuild
  the image to pick the fixes up**; an image built before this change still carries them.
- **Libraries:** `go-authbyte` → v0.29.1 (from v0.23.1), `go-platform-kit` → v1.11.4,
  `go-sec-events` → v1.2.2, `go-gdpr-audit` → v1.1.6, `go-web-eid` → v0.15.5, azugo → v0.40.0,
  `fasthttp` → v1.75.0, plus 38 indirect modules with them. The go-authbyte releases in between add
  features this service does not use, with one visible change: when the authorization server refuses
  a token request, the error no longer repeats the server's answer, so a log line built from that
  error stops carrying it (the message is now `the token call responded <status>`). None of azugo
  v0.40.0's behaviour changes reaches this service. The pre-authentication session cookie is written
  by `go-web-eid` through fasthttp directly, not through azugo's cookie helpers, so the new cookie
  naming does not apply to it; the service issues no redirects after a non-GET request, makes no
  outbound calls through azugo's HTTP client and implements no azugo cache.

### Notes

- The image build now caches Go modules and compiled packages between builds. The binary is built by
  the same command with the same flags; only the build's layer order and caches changed.
- CI's linter moved to golangci-lint v2.14.0. The earlier release cannot read Go 1.27.2's compiled
  standard library and stops before linting anything.
- The gate is green on Go 1.27.2: `go mod verify`, `go mod tidy -diff`, build, vet, `gofmt`,
  golangci-lint v2.14.0, `go test -race` with **0 races**; `govulncheck` reports **no
  vulnerabilities found**.

## v0.1.1

### Fixed — a version tag points at the signed image digest again

Publishing a release re-pointed the version tag by rewrapping the image manifest into a new
manifest list, which gave the tag a **different digest from the one the signature covers** — so
verifying the signature on a version tag failed. The retag is now a plain pull, tag and push, which
keeps the digest and therefore keeps the signature valid. Separately, a release published right
after a merge could race the branch build; the job now waits for the image to be published before
tagging.

**A version tag published before this needs one release re-publish** to be re-pointed at the signed
digest. Verifying the rolling `:develop` or `:latest` tag was never affected.

### Changed — the metrics endpoint no longer offers OpenMetrics

A scraper that asked for the OpenMetrics format by sending `Accept: application/openmetrics-text`
used to be answered in it, with the `# EOF` terminator that format requires. This service now
answers in the Prometheus text format whatever the scraper asks for, and writes no `# EOF`:

```http
GET /metrics
Accept: application/openmetrics-text

200 OK
Content-Type: text/plain; version=0.0.4; charset=utf-8
```

**The metric names, labels and values are unchanged**, so Prometheus — and anything else that
accepts the plain-text exposition format — needs nothing done. Two setups need a look: a scrape
configuration that *requires* the OpenMetrics content type, and a check that reads a missing
`# EOF` as a truncated scrape. Both need their expectation relaxed.

The endpoint itself is unchanged otherwise: still `/metrics` (or `METRICS_PATH`), still enabled by
default, and still answered only for trusted addresses (`METRICS_TRUSTED_IPS`, `127.0.0.1` by
default) — so if nothing scrapes this service, there is nothing to do. The change arrives from the
web framework this service is built on rather than from a change of its own, carried in with the
shared libraries below.

### Notes

- The shared libraries moved to their current releases — the auth client at v0.21.0 and the
  platform kit at v1.11.2 — which carried the web framework, the HTTP stack and the JOSE library up
  with them. No endpoint, field, error or setting of this service changed, and no configuration
  needs touching. The move also clears two published advisories in the cryptography library this
  service depends on; a third has no fix available yet and was already present before the move, and
  the vulnerability scanner reports nothing this service's own code can reach.

### Changed — the shared libraries move to their current releases

`go-platform-kit` v1.11.3, `go-authbyte` v0.23.1, `go-web-eid` v0.15.4, `go-gdpr-audit` v1.1.5 and
`go-sec-events` v1.2.1. No endpoint, field, error or setting changes with them, nothing in your
configuration needs touching, and this service's own behaviour is unchanged — token validation,
certificate checks and the OCSP path all behave exactly as before, and the OCSP parsing code in
`go-web-eid` is byte-identical across its own dependency move. Two crossed releases are worth
naming: `go-authbyte` v0.23.0 added a way to tell a natural person's identity code from an
organisation's, and `go-sec-events` v1.2.0 allows a security event to be emitted from work with no
request behind it. Both are additions to the libraries.

## v0.1.0

Initial code.

The Web eID engine service as first released: validates the Web eID authentication token an
eID smart card produces — token signature, certificate chain against trusted CA material,
OCSP revocation, site-origin binding, single-use challenge nonce — and prepares and finalizes
card-based signing (algorithm/hash negotiation, raw signature return and optional verify),
behind inbound service authentication, with a trust bundle synced from the platform's
trust-anchor service. MIT.
