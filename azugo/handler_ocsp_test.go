package webeidazugo

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOCSPTransportIsUsedAtSignIn(t *testing.T) {
	pki := newAzugoPKI(t)

	// The same card certificate, naming a responder.
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(3),
		RawSubject:   pki.leaf.RawSubject,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		OCSPServer:   []string{"http://ocsp.invalid/"},
	}, pki.caCert, pki.leafKey.Public(), pki.caKey)
	qt.Assert(t, qt.IsNil(err))
	pki.leaf, err = x509.ParseCertificate(der)
	qt.Assert(t, qt.IsNil(err))

	cfg := testConfig(t, pki.writeCABundle(t))
	cfg.OCSPEnabled = true

	var calls atomic.Int32
	h, err := New(cfg, WithOCSPTransport(roundTripFunc(func(*http.Request) (*http.Response, error) {
		calls.Add(1)
		return nil, errors.New("no responder in this test")
	})))
	qt.Assert(t, qt.IsNil(err))

	app := azugo.NewTestApp()
	qt.Assert(t, qt.IsNil(h.Bind(app.App)))
	app.Start(t)
	t.Cleanup(app.Stop)
	tc := app.TestClient()

	chResp, err := tc.Get("/auth/challenge")
	qt.Assert(t, qt.IsNil(err))
	cookie := sessionCookie(t, chResp)
	body, _ := chResp.BodyUncompressed()
	var ch ChallengeResponse
	qt.Assert(t, qt.IsNil(json.Unmarshal(body, &ch)))
	fasthttp.ReleaseResponse(chResp)

	loginResp, err := tc.PostJSON("/auth/login", LoginRequest{AuthToken: pki.signToken(t, testOrigin, ch.Nonce)},
		tc.WithHeader("Cookie", "WEBEID_SESSION="+cookie))
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(loginResp)

	qt.Check(t, qt.Equals(calls.Load(), int32(1)))
	qt.Check(t, qt.Equals(loginResp.StatusCode(), fasthttp.StatusBadGateway))
}
