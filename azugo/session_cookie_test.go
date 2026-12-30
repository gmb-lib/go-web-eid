package webeidazugo

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	webeid "github.com/gmb-lib/go-web-eid"
	"github.com/gmb-lib/go-web-eid/signing"
)

// clockedStore stamps each nonce with the test's clock.
type clockedStore struct{ webeid.ChallengeNonceStore }

func (s clockedStore) Put(ctx context.Context, nonce *webeid.ChallengeNonce) error {
	nonce.IssuedAt = timeNow()
	return s.ChallengeNonceStore.Put(ctx, nonce)
}

// browser keeps the session cookie the way a browser does: it drops it once
// its Max-Age is over on the test's clock.
type browser struct {
	t       *testing.T
	app     *azugo.TestApp
	value   string
	expires time.Time
}

func (b *browser) cookie() string {
	if b.value == "" || !timeNow().Before(b.expires) {
		return ""
	}
	return b.value
}

// keep stores the cookie a response sets and returns it, or nil when the
// response sets none.
func (b *browser) keep(resp *fasthttp.Response) *fasthttp.Cookie {
	raw := resp.Header.PeekCookie("WEBEID_SESSION")
	if len(raw) == 0 {
		return nil
	}
	c := &fasthttp.Cookie{}
	qt.Assert(b.t, qt.IsNil(c.ParseBytes(raw)))
	b.value = string(c.Value())
	b.expires = timeNow().Add(time.Duration(c.MaxAge()) * time.Second)
	return c
}

func (b *browser) challenge() (string, *fasthttp.Cookie) {
	tc := b.app.TestClient()
	resp, err := tc.Get("/auth/challenge", tc.WithHeader("Cookie", "WEBEID_SESSION="+b.cookie()))
	qt.Assert(b.t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(b.t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))
	body, err := resp.BodyUncompressed()
	qt.Assert(b.t, qt.IsNil(err))
	var ch ChallengeResponse
	qt.Assert(b.t, qt.IsNil(json.Unmarshal(body, &ch)))
	return ch.Nonce, b.keep(resp)
}

func (b *browser) post(path string, req any) (int, *fasthttp.Cookie) {
	tc := b.app.TestClient()
	resp, err := tc.PostJSON(path, req, tc.WithHeader("Cookie", "WEBEID_SESSION="+b.cookie()))
	qt.Assert(b.t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	return resp.StatusCode(), b.keep(resp)
}

// newBrowser starts an app with a movable clock; advance moves it on.
func newBrowser(t *testing.T, pki *azugoPKI) (b *browser, advance func(time.Duration)) {
	t.Helper()
	now := time.Now()
	timeNow = func() time.Time { return now }
	t.Cleanup(func() { timeNow = time.Now })

	cfg := testConfig(t, pki.writeCABundle(t))
	h, err := New(cfg, WithNonceStore(clockedStore{NewSessionStore(cfg)}))
	qt.Assert(t, qt.IsNil(err))

	app := azugo.NewTestApp()
	qt.Assert(t, qt.IsNil(h.Bind(app.App)))
	app.Start(t)
	t.Cleanup(app.Stop)

	return &browser{t: t, app: app}, func(d time.Duration) { now = now.Add(d) }
}

// A challenge asked for late in the cookie's life still has its cookie when the
// card holder signs in.
func TestSecondChallengeOutlivesFirstCookie(t *testing.T) {
	pki := newAzugoPKI(t)
	b, advance := newBrowser(t, pki)

	_, first := b.challenge()
	qt.Assert(t, qt.IsNotNil(first))

	advance(4 * time.Minute)
	nonce, second := b.challenge()

	advance(2 * time.Minute)
	status, _ := b.post("/auth/login", LoginRequest{AuthToken: pki.signToken(t, testOrigin, nonce)})
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK))

	// Same session, whole lifetime again, same attributes.
	qt.Assert(t, qt.IsNotNil(second))
	qt.Check(t, qt.Equals(string(second.Value()), string(first.Value())))
	for _, c := range []*fasthttp.Cookie{first, second} {
		qt.Check(t, qt.Equals(c.MaxAge(), 300))
		qt.Check(t, qt.Equals(string(c.Path()), "/"))
		qt.Check(t, qt.Equals(string(c.Domain()), ""))
		qt.Check(t, qt.IsTrue(c.HTTPOnly()))
		qt.Check(t, qt.IsTrue(c.Secure()))
		qt.Check(t, qt.Equals(c.SameSite(), fasthttp.CookieSameSiteStrictMode))
	}
}

// Only a challenge renews the cookie: the other routes leave the one the
// browser has to run out.
func TestOtherRoutesDoNotRenewCookie(t *testing.T) {
	pki := newAzugoPKI(t)
	b, advance := newBrowser(t, pki)

	nonce, _ := b.challenge()
	advance(time.Minute)

	status, renewed := b.post("/auth/login", LoginRequest{AuthToken: pki.signToken(t, testOrigin, nonce)})
	qt.Assert(t, qt.Equals(status, fasthttp.StatusOK))
	qt.Check(t, qt.IsNil(renewed))

	status, renewed = b.post("/sign/certificate", SigningCertificateRequest{
		Certificate: base64.StdEncoding.EncodeToString(newSigningCert(t, pki)),
		SupportedSignatureAlgorithms: []signing.SignatureAlgorithm{
			{CryptoAlgorithm: "ECC", HashFunction: "SHA-384", PaddingScheme: "NONE"},
		},
	})
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK))
	qt.Check(t, qt.IsNil(renewed))

	status, renewed = b.post("/sign/finalize", FinalizeRequest{
		Signature:       base64.StdEncoding.EncodeToString([]byte{0x01}),
		AuthCertificate: base64.StdEncoding.EncodeToString(pki.leaf.Raw),
	})
	qt.Check(t, qt.Equals(status, fasthttp.StatusOK))
	qt.Check(t, qt.IsNil(renewed))
}
