package webeidazugo

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	webeid "github.com/gmb-lib/go-web-eid"
)

// issuedRecorder passes through to a store and notes when the last nonce was
// issued.
type issuedRecorder struct {
	webeid.ChallengeNonceStore
	issuedAt time.Time
}

func (r *issuedRecorder) Put(ctx context.Context, nonce *webeid.ChallengeNonce) error {
	r.issuedAt = nonce.IssuedAt
	return r.ChallengeNonceStore.Put(ctx, nonce)
}

// Sign-in takes a nonce that is exactly as old as Configuration.NonceTTL and
// refuses an older one, for a lifetime shorter and longer than the default.
func TestLoginNonceLifetime(t *testing.T) {
	pki := newAzugoPKI(t)
	caPath := pki.writeCABundle(t)
	t.Cleanup(func() { timeNow = time.Now })

	const short, long = 90 * time.Second, 20 * time.Minute

	tests := []struct {
		name   string
		ttl    time.Duration
		age    time.Duration
		status int
	}{
		{"short lifetime, just inside", short, short, fasthttp.StatusOK},
		{"short lifetime, just past", short, short + time.Nanosecond, fasthttp.StatusUnauthorized},
		{"long lifetime, just inside", long, long, fasthttp.StatusOK},
		{"long lifetime, just past", long, long + time.Nanosecond, fasthttp.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig(t, caPath)
			cfg.NonceTTL = tt.ttl
			store := &issuedRecorder{ChallengeNonceStore: NewSessionStore(cfg)}
			h, err := New(cfg, WithNonceStore(store))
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

			now := store.issuedAt.Add(tt.age)
			timeNow = func() time.Time { return now }

			resp, err := tc.PostJSON("/auth/login", LoginRequest{AuthToken: pki.signToken(t, testOrigin, ch.Nonce)},
				tc.WithHeader("Cookie", "WEBEID_SESSION="+cookie))
			qt.Assert(t, qt.IsNil(err))
			defer fasthttp.ReleaseResponse(resp)
			qt.Check(t, qt.Equals(resp.StatusCode(), tt.status))
			if tt.status != fasthttp.StatusOK {
				out, _ := resp.BodyUncompressed()
				qt.Check(t, qt.Not(qt.StringContains(string(out), testIDCodeEE())))
			}
		})
	}
}
