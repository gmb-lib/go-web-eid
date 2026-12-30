# go-web-eid

A native Go implementation of the [Web eID](https://www.id.ee/en/article/web-eid/)
authentication-token validation and eID-card signing-operations back end.

`go-web-eid` is wire-compatible with the unmodified Web eID client components
(`web-eid.js`, the browser extension and the native application) and mirrors the
public API of the official Java reference library, so existing RIA documentation
maps onto it directly.

The library is split into:

- a **framework-agnostic core** (`github.com/gmb-lib/go-web-eid`) that depends
  only on the Go standard library and `golang.org/x/crypto`; and
- a thin **Azugo HTTP integration** (`github.com/gmb-lib/go-web-eid/azugo`) that
  exposes the four endpoints the `web-eid.js` flow expects.

## Scope

In scope: challenge-nonce generation/storage, authentication-token parsing and
validation (chain, validity, key usage, policies, OCSP, signature), and the
card-operations signing flow (signing-certificate validation, algorithm/hash
negotiation, digest relay, auth-certificate surfacing). **As of v0.9.0 also
"verified finalize"** — optional signature-value verification
(`signing.VerifySignatureValue`) + authentication↔signing **identity binding**
(`certificate.CheckSameNaturalPerson`, `certificate/policy.go`) + an OCSP
responder allowlist; `/sign/finalize` returns `signatureVerified`/`identityBound` when
given `digest`+`signingCertificate`. ECDSA signature bytes are still surfaced as
raw P1363 (no DER re-encoding).

Out of scope: signature-container assembly and validation (XAdES/ASiC-E,
PAdES, …). Those belong to the integrating back end, which can plug in any tool
it prefers (e.g. EU DSS, DigiDoc). The library never builds or validates a
container and never sees document bytes.

## Installation

```sh
go get github.com/gmb-lib/go-web-eid
```

See [`CHANGELOG.md`](./CHANGELOG.md) for what each release changed, and what it means for code that
already uses this library, before you bump.

## Quickstart — authentication-token validation (core)

```go
import (
    webeid "github.com/gmb-lib/go-web-eid"
    "github.com/gmb-lib/go-web-eid/certificate"
)

// Load intermediate CA trust anchors (use intermediates, not roots).
cas, _ := certificate.LoadCertificatesFromDir("/etc/webeid/cacerts")

validator, _ := webeid.NewAuthTokenValidatorBuilder().
    WithSiteOrigin("https://example.org").            // https://host[:port], no trailing slash
    WithTrustedCertificateAuthorities(cas...).
    Build()                                            // OCSP on, Mobile-ID policies disallowed

// Issue a challenge nonce per request.
const nonceTTL = 5 * time.Minute                       // the value of webeid.DefaultNonceTTL
store := webeid.NewInMemoryStore(sessionKeyFunc, nonceTTL)
gen, _ := webeid.NewChallengeNonceGeneratorBuilder().
    WithChallengeNonceStore(store).
    Build()
nonce, _ := gen.GenerateAndStoreNonce(ctx)

// Later, validate the token returned by web-eid.js authenticate().
token, _ := webeid.Parse(rawTokenJSON)
stored, err := store.GetAndRemove(ctx)                 // single-use
if err != nil {
    return err                                         // no nonce, or already used
}
if stored.Expired(time.Now(), nonceTTL) {
    return exceptions.ErrChallengeNonceExpired         // github.com/gmb-lib/go-web-eid/exceptions
}
cert, err := validator.Validate(ctx, token, stored.Base64EncodedNonce)
```

The nonce lifetime belongs to the store and to whoever takes the nonce out of it; the generator
only records when the nonce was issued. A store is built with the lifetime (the in-memory store
drops older entries on the next `Put`, the `redisstore` one sets it as the key's expiry), and the
sign-in code checks `ChallengeNonce.Expired` before it validates the token. In the Azugo
integration `Configuration.NonceTTL` (`WEBEID_NONCE_TTL`) is used for the default store, for that
check on `/auth/login` and for the session cookie; a store passed with `WithNonceStore` is built
with its own. `/auth/validate` checks no age: there the service that issued the challenge does.

The signed datagram is `hash(origin) ‖ hash(challenge)`, hashed again by the
signature algorithm (the double-hash described in the specification). ECDSA
signatures are accepted in raw IEEE P1363 `r ‖ s` form, as emitted by the native
application.

### Runtime-reloadable trust

The trusted-CA set can be replaced while requests are in flight. Build a
`certificate.TrustStore` and share it between components (`WithTrustStore` on
the validator builder, `signing.Options.Trust` on the signer); calling
`Reload` swaps the whole set atomically — a check that already started
finishes against the set it started with, and `Reload` refuses to empty a
store. `certificate.NewRuntimeTrustStore` starts a store **empty** (every
verification fails until the first `Reload`) for deployments where trust
material is delivered at runtime, e.g. by a trust-list synchronizer. The
Azugo handler exposes the same lifecycle as `Handler.ReloadTrust()` (re-read
the configured path and apply it) plus the `WithRuntimeTrust()` construction
option to allow starting on an empty or missing trust source.

## Quickstart — Azugo integration

```go
import webeidazugo "github.com/gmb-lib/go-web-eid/azugo"

cfg := &webeidazugo.Configuration{
    Origins:               []string{"https://example.org"},
    TrustedCACertsPath:    "/etc/webeid/cacerts",
    NonceTTL:              5 * time.Minute,
    OCSPEnabled:           true,
    OCSPRequestTimeout:    5 * time.Second,
    SessionCookieName:     "WEBEID_SESSION",
    SigningHashPreference: []string{"SHA-256", "SHA-384", "SHA-512"},
}

h, _ := webeidazugo.New(cfg)
_ = h.Bind(router) // registers the endpoints below
```

| Method & path | Purpose |
|---|---|
| `GET /auth/challenge` | issue a challenge nonce |
| `POST /auth/login` | validate the authentication token, log in |
| `POST /sign/certificate` | validate the signing certificate, negotiate algorithm/hash |
| `POST /sign/finalize` | return the card's signed digest + auth certificate to the caller |

After `/auth/login` or `/auth/validate`, middleware that wraps the handlers reads the card
holder with `webeidazugo.SubjectFromContext(ctx)`. The holder is not made the request's
user, so the national identity code never lands in the request's log lines.

Each route runs behind the `EnsureSession` pre-auth cookie middleware (HttpOnly,
Secure, SameSite=Strict). The cookie lasts as long as a challenge; `/auth/challenge` sets it again,
with the same session, each time it gives one out, and no other route renews it. Enable CSRF
protection on the `POST` routes in your application.

## Configuration (environment variables)

| Variable | Default | Notes |
|---|---|---|
| `WEBEID_ORIGIN` | – | `https://host[:port]`, no trailing slash |
| `WEBEID_TRUSTED_CA_CERTS_PATH` | – | file or directory of intermediate CA certs |
| `WEBEID_NONCE_TTL` | `5m` | challenge-nonce lifetime |
| `WEBEID_OCSP_ENABLED` | `true` | toggle OCSP revocation checks |
| `WEBEID_OCSP_REQUEST_TIMEOUT` | `5s` | per-request OCSP timeout |
| `WEBEID_DESIGNATED_OCSP_URL` | – | optional designated responder URL |
| `WEBEID_SESSION_COOKIE_NAME` | `WEBEID_SESSION` | pre-auth session cookie |
| `WEBEID_SIGNING_HASH_PREFERENCE` | `SHA-256,SHA-384,SHA-512` | ordered hash preference |

## Security

- Nonce: ≥ 256-bit entropy, single-use (`GetAndRemove`), TTL-checked, session-bound.
- Certificate chain is always verified to a configured **intermediate** CA and
  checked with OCSP; the `unverifiedCertificate` is never trusted before validation.
- Standard-library crypto only; no cgo.
- HTTPS-only origin; the extension also enforces this client-side.

An OCSP answer is accepted only when it is about the certificate asked for (serial number and
issuer), is fresh, and is signed by the issuer or by a certificate the issuer signed for OCSP
signing (extended key usage `OCSPSigning`) that is valid now. A designated service with a named
`ResponderCertificate` must sign with that very certificate. A nonce in the answer must be the one
sent. An answer with no nonce at all is accepted, because not every responder returns it; what
bounds its replay is its age: `AllowedResponseTimeSkew` plus `MaxResponseThisUpdateAge`, 17 minutes
by default. The default transport does not follow redirects.

## Contributing

Bug reports and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) names the gate a
change has to pass, what a change to this library needs, and the sign-off every commit carries.

Suspected vulnerabilities go through the private route in [SECURITY.md](SECURITY.md) — never a
public issue.

## License

See [LICENSE](LICENSE).
