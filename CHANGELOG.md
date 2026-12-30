# Changelog

Notable changes to this library, newest first. Versions are git tags; this file is written
for whoever bumps the dependency — what changed, and what it means for code that already
uses it.

## v0.20.0

**The revocation check accepts fewer answers. A responder that signs with a certificate not made for OCSP signing, or
that redirects, now fails a sign-in. `WithNonceTTL` on the nonce generator's builder is removed.**

### Changed

- **Refused now, accepted before** (as `ErrOCSPRequestFailed`):
  - an answer about another serial number, or naming another issuer (name hash or key hash);
  - a nonce in the answer's `responseExtensions` that is not the one sent;
  - a signer certificate sent in the answer without the `OCSPSigning` extended key usage (`anyExtendedKeyUsage` does
    not count), or outside its validity (with `AllowedResponseTimeSkew`);
  - with a named `ResponderCertificate`: an answer signed by any other certificate, including one the named one issued;
  - an answer longer than 32 KiB (it was cut at 1 MiB): `ocsp.HTTPClient` refuses it before anything in it is verified;
  - an HTTP redirect: `ocsp.HTTPClient` no longer follows one. A `Client` of your own decides for itself.
- **The request's nonce is a DER `OCTET STRING`** holding the 16 random bytes, as RFC 9654 has it; it was sent raw.
- **Accepted now, refused before:** an answer with several entries (the one about the certificate is read), an issuer
  that is not self-signed and sends its own certificate, and a named responder that sends its own certificate when
  that certificate was issued by an authority.

### Removed

- **`ChallengeNonceGeneratorBuilder.WithNonceTTL` is gone.** Nothing read the value it set, so your nonces live as long
  as before. Drop the call and give the lifetime to the store (`NewInMemoryStore`, `redisstore.New`), then check it
  where you take the nonce out (`ChallengeNonce.Expired`). With the Azugo handler, set `Configuration.NonceTTL`.

### Fixed

- **Azugo: `WithOCSPTransport` reaches the sign-in check too.** It reached only the check of a signing certificate, so
  sign-in requests to the responder now go through your transport.
- **Azugo: a second challenge no longer outlives the session cookie.** The cookie was set only when the browser had
  none, so a sign-in with a challenge asked for late in its life could find no challenge. `GET /auth/challenge` now
  sets it again, for the same session and with its whole lifetime. There is nothing to change on your side.

### Before you bump

- Check that your responder signs with the issuer's key or with a certificate carrying `OCSPSigning` (or set it as
  `ResponderCertificate`), and that its URL answers without a redirect.
- A responder that returns the nonce some other way than as sent is refused; list it in `NonceDisabledURLs`
  (`WEBEID_OCSP_NONCE_DISABLED_URLS`; for a designated service `NonceDisabled`).

## v0.19.0

**The card holder is no longer the request's user.**

### Changed

- **`POST /auth/login` and `POST /auth/validate` leave `ctx.User()` alone.** They used to replace it with the card
  holder, with the national identity code as its ID, and Azugo then wrote that code as `user.id` into every later log
  line of the request. Code that read `ctx.User()` after these handlers (the ID, `given_name`, `family_name`, `name`)
  reads `webeidazugo.SubjectFromContext(ctx)` instead. The response bodies do not change.

### Added

- `webeidazugo.SubjectFromContext(ctx)`: the validated subject of the current request.
- `(*webeidazugo.Handler).TrustedCount()`: how many CA certificates are trusted now.

## v0.18.0

**Brings Azugo v0.53.** No source change in this library.

### Changed

- **Azugo v0.53.0 and Azugo Core v0.52.2**, with the remaining dependency graph refreshed (`valkey-go` v1.0.81,
  `golang.org/x/crypto` v0.62.0). A service that takes this version inherits them:
  - **A proxy listed by address stays trusted** after the real-address middleware: `ctx.IsTrustedProxy()` judges the
    connection's peer, no longer the client address taken from the headers, so with `REVERSE_PROXY_TRUSTED_IPS` as an
    address list `IsTLS()`, `Host()` and the forwarded prefix now work (they were ignored). Code that rewrites the remote
    address uses `ctx.SetRemoteAddr`, which keeps the peer.
  - **`ctx.JSON` writes into a pooled buffer** that is taken back once the response is written: do not keep
    `ctx.Response().Body()` past that; copy what must outlive the request.
  - **`ctx.Accepts` and `ctx.AcceptsExplicit` honour `q` weights:** the most specific range decides, and one with `q=0`
    is refused.
  - **New:** `ctx.SetTraceContext`, `ctx.TraceID()` and `ctx.SpanID()`.

## v0.17.0

**Requires Go 1.27.5** (was 1.27.4) **and brings Azugo v0.52.** No source change in this library.

### Changed

- **Azugo v0.52.1, Azugo Core v0.52.1 and fasthttp v1.83.0**, with the remaining dependency graph refreshed
  (`github.com/redis/go-redis/v9` v9.24.1, `golang.org/x/crypto` v0.61.0, miniredis v2.41.0 for the tests). A service
  that takes this version inherits Azugo v0.52, so read what it changes for the service:
  - **Cookies are secure by default.** Every `ctx.Cookie.Set` and `Clear` without the new `azugo.CookieInsecure()`
    gets HttpOnly, SameSite=Lax (unless an option sets it), an empty Domain, and, when the request is TLS or the app is
    not in development, Secure and a `__Host-` (root path) or `__Secure-` (scoped path) name prefix; HttpOnly, Domain,
    Path and Secure cannot be loosened by an option. A cookie a browser script must read needs `CookieInsecure()`.
    `azugo.CookieDefaultSecurity()` is removed, so the build stops where it is called. `ctx.Cookie.Get` reads exactly
    the name `Set` writes and no longer falls back to another prefix variant.
  - **A request context after its request ends:** `Value()` and `Deadline()` answer nothing, and `Err()` stays
    `context.Canceled` once `Done()` has closed (the panic `context: internal error: missing cancel error` is gone).
  - **Forwarded headers are read from the right:** only the values of the `REVERSE_PROXY_LIMIT` nearest proxies
    (default 1) count, and `REVERSE_PROXY_LIMIT=0` now means none. A trusted proxy's `X-Forwarded-Prefix` goes before
    the base path in `BasePath()`, `BaseURL()`, redirects and default cookie paths.
  - **New:** `ctx.IsSameOrigin()`, `ctx.IsCrossOrigin()` and `middleware.CrossOriginProtection`.
  - **fasthttp v1.83.0** (Azugo itself is built on v1.81.0) is a security release: received request trailers are no
    longer read as headers, a form body is parsed only under the exact `application/x-www-form-urlencoded` media type,
    secure error messages carry no request data, and an HTTPS-to-HTTP redirect drops credentials.

## v0.16.0

**Requires Go 1.27.4** (was 1.27.3) **and brings Azugo v0.50.** No source change in this library.

### Changed

- **Azugo v0.50.2, Azugo Core v0.50.1, OpenTelemetry v0.50.0 and fasthttp v1.79.0**, with the remaining dependency graph refreshed. A service that takes this version inherits Azugo v0.50, so read what it changes for the service: `ctx.Body.Bytes()`, `ctx.Form.Values()`, `StringOptional()`, `FileOptional()` and `Files()` now return `(value, error)` and stop the build until the error is handled (answer it with `ctx.Error(err)`); the framework now holds a request body to a limit (the route's `ctx.SetMaxBodySize`, else `SERVER_MAX_REQUEST_BODY_SIZE`, else 4 MiB) and answers 413 over it, so a route that takes larger uploads must set its own; a form or multipart body is read only when a handler asks for it; a gzip multipart body is now held to the limit after unpacking (v0.50.2). `golang.org/x/crypto` moves to v0.59.0.

## v0.15.6

Dependency maintenance. The module now requires Go 1.27.3 (was 1.27.2); CI follows the version
in `go.mod`.

- Updated Azugo to v0.40.2, Azugo Core to v0.40.1, fasthttp to v1.77.0, and `golang.org/x/net`
  to v0.61.0, with the remaining dependency graph refreshed.

## v0.15.5

A security and dependency release with two things to act on: **this library now needs Go 1.27.2**,
and it **requires azugo v0.40.0**, which your service inherits when it takes this version. Nothing
this library does behaves differently.

### Changed

- **The module declares `go 1.27.2`** (was `1.27.0`). Go 1.27.2 fixes standard-library
  vulnerabilities that this library's code reaches under 1.27.0. `govulncheck` found eight it calls
  before the move and none after it: GO-2026-6603, -6605, -6607, -6608, -6610, -6611, -6613 and
  -6617, in `net/http`, `crypto/tls`, `net/textproto` and `mime/multipart`. Raise your own module's
  `go` directive to `1.27.2`; from there the go command downloads and uses that toolchain by itself.
  CI that reads `go-version-file: go.mod` follows with no workflow edit.

- **`azugo.io/azugo` and `azugo.io/core` → v0.40.0** (were v0.38.1). The one azugo change near this
  library is cookie handling: azugo's cookie helpers now resolve `__Host-` and `__Secure-` variants
  by their bare name. The pre-auth session cookie here is read and written through fasthttp
  directly, not through those helpers, so its name and attributes are exactly what they were. What
  azugo v0.40.0 changes for a service (a redirect after a non-GET request answers `303`, a wider
  cache interface, outbound calls that stop at the request deadline, one more cache at start) is
  listed in the `go-platform-kit` v1.11.4 notes and arrives with azugo, not through this library.

### Notes

- **`golang.org/x/crypto` → v0.58.0** (was v0.57.0). This library uses exactly one package from it,
  `x/crypto/ocsp`, and that package is **byte-identical** between the two versions (compared in the
  module cache). Nothing about how an OCSP response is parsed or checked changes.

- **Also moved:** `fasthttp` → **v1.75.0**; `go-redis` → **v9.23.0** and `miniredis` → **v2.40.0**,
  both used only by the tests; and indirect modules including `go-brrr` → v1.2.0,
  `validator/v10` → v10.30.5, `golang.org/x/sys` → v0.49.0 and `golang.org/x/text` → v0.43.0. CI's
  pinned GitHub Actions moved to their current commits.

- **CI's linter moved to golangci-lint v2.14.0** (was v2.13.1). The earlier release cannot read Go 1.27.2's
  compiled standard library and stops before linting anything. No code changed with it.

- The gate is green on Go 1.27.2: `go mod verify`, `go mod tidy -diff`, build, vet, `gofmt`,
  golangci-lint v2.14.0, and `go test -race` across all nine packages with **0 races**;
  `govulncheck` reports nothing this library calls.

## v0.15.4

Dependency maintenance with one thing to act on: **this library now needs Go 1.27**. No source
changed here, and every dependency that moved was checked against what this library actually
uses — none of it reaches your code.

### Changed

- **The module declares `go 1.27.0`** (was `1.26.6`), so your own module has to be on Go 1.27
  before it can build against this one. A dependency's `go` line does **not** make the go command
  fetch a newer toolchain for you — measured both ways: a consumer whose own `go` directive is
  lower stops with a `requires go >= 1.27.0 (running go 1.26.6)` error, and it stops there with
  `GOTOOLCHAIN` on its `auto` default just as it does under `local`. Raise your own `go` directive
  to `1.27.0` first; from there the go command downloads and uses the 1.27 toolchain by itself.
  CI that reads `go-version-file: go.mod` follows the bump with no workflow edit — a workflow
  naming a Go version in the YAML needs that line changed.

### Notes

- **`golang.org/x/crypto` → v0.57.0** (was v0.55.0). This library uses exactly one package from it,
  `x/crypto/ocsp`, and that package is **byte-identical** between the two versions (compared file by
  file in the module cache). Nothing about how an OCSP response is parsed or checked changes.

- **`azugo.io/azugo` and `azugo.io/core` → v0.38.1** (was v0.38.0). Between those two releases
  `azugo` changes one file, `middleware/metrics.go`, and `core` changes one, `cache/options.go` —
  and that one only drops a lint directive. This library has no metrics code and imports only
  `core/validation`, so neither touches it. The metrics change is real but arrives in a service
  through whatever binds azugo's metrics configuration, not through here: from azugo v0.38.1 the
  metrics endpoint stops negotiating OpenMetrics and always answers
  `text/plain; version=0.0.4; charset=utf-8` with no `# EOF` terminator. **Check your scrape
  configuration before you deploy** if it demands the OpenMetrics content type.

- **`github.com/valyala/fasthttp` → v1.74.0** (was v1.73.0), which swaps the brotli implementation
  underneath: `github.com/andybalholm/brotli` leaves the dependency graph and
  `github.com/molecule-man/go-brrr` v1.1.0 takes its place. This library touches fasthttp only in
  the azugo session handling and compresses nothing. Also moved indirectly:
  `go-playground/validator/v10` → v10.30.4, `klauspost/compress` → v1.20.0, `golang.org/x/sys` →
  v0.48.0, `golang.org/x/text` → v0.42.0.

- The wider fasthttp and x/crypto releases change a great many files upstream. What is written
  above is what was read and measured against *this* library — not a review of those releases.

- The gate is green on the new set: `go mod verify`, `go mod tidy -diff`, build, vet, `gofmt`, and
  `go test -race` across all nine packages with **0 races**; `govulncheck` reports nothing this
  library calls.

## v0.15.3

Repository housekeeping only. No library code changed, so a bump from v0.15.2 asks nothing of you.
*(Written after the fact — the tag went out without an entry.)*

### Notes

- The repository gained a code of conduct, and the advisory DCO workflow was removed now that the
  sign-off is enforced by the organisation's app together with a branch ruleset. What a
  contribution has to carry is unchanged.

## v0.15.2

### Changed

- **`azugo.io/azugo` and `azugo.io/core` → v0.38.0.** Nothing in this library's own surface
  changes with them: build, vet, tests, linter and `go mod tidy -diff` all pass unchanged.

  One thing in that framework release is worth knowing if you use it directly too: `user.Basic`'s
  `MarshalJSON` **moved to a pointer receiver**, so a `Basic` *value* no longer satisfies
  `json.Marshaler` and marshalling one by value silently produces default field JSON instead of the
  custom form — no compile error. This library only ever holds the pointer that `user.New` returns,
  so its own behaviour is unaffected.

### Notes

- The repository gained the open-source kit it was missing — `SECURITY.md`, `CONTRIBUTING.md`,
  a secret-scan configuration and the README sections pointing at them — plus this file. No code
  changed with any of it.

---

The entries below were **reconstructed from git history** rather than written at the time, so they
say what each tag contains, not why it was decided. They cover what a consumer would have to act on;
releases that only moved dependencies are named as such.

## v0.15.1

- **JWKS key parsing now validates the point.** A P-256 key from a JWKS is built by parsing the SEC 1
  uncompressed encoding instead of assigning the raw coordinates, so **a point that is not on the
  curve is rejected** at parse time rather than becoming a key that silently fails every
  verification afterwards. **An oversized coordinate is rejected** too. A coordinate shorter than 32
  bytes — a producer that stripped leading zeros, which RFC 7518 says it should not — is still
  accepted and left-padded; that was already true, and dropping it would have been a behaviour
  change rather than a fix.

## v0.15.0

- Dependency update only.

## v0.14.0

- **Trust can be reloaded at runtime, without restarting the process.** New: `NewRuntimeTrustStore`
  (a store that starts empty), `TrustStore.Reload`, the `WithRuntimeTrust()` option and
  `Handler.ReloadTrust()`. A reload swaps an atomic snapshot; it refuses to leave the store empty,
  and a failed reload keeps the current set serving rather than dropping it.
- `TrustStore.Intermediates()` and the other readers are unchanged in signature and now read through
  that snapshot, so they stay correct while a reload is in flight.
- **New exported error: `ErrNoCertificatesFound`.** A trust source that was readable but held no
  certificates already failed; the failure can now be matched with `errors.Is` instead of by its
  message.

## v0.13.2 · v0.13.1

- Dependency updates only.

## v0.13.0

- **Breaking: `KeySet.JWKS()` now returns `(JWKS, error)`** — it was `JWKS` alone. A key that cannot
  be encoded as a JWK now surfaces as an error instead of being silently dropped from the set an
  endpoint publishes. `MarshalJWKS` is unchanged for callers.
- `azugo.io/*` → v0.35.1.

## v0.12.0

- **Breaking: `Configuration.Origin string` became `Configuration.Origins []string`.** The same
  engine can now validate tokens from more than one front-end origin, and a token verifies against
  whichever listed origin the browser actually used. The environment variable keeps its name,
  `WEBEID_ORIGIN`, and accepts a comma-separated list. Code that sets the field in Go must be
  updated; a deployment setting a single origin needs no change.

## v0.11.0

- **`AuthTokenValidatorBuilder.WithSiteOrigins(origins ...string)`** — the validator half of the
  same multiple-origin support.

## v0.10.0 and earlier

- Not reconstructed. See the git history and the tag list.
