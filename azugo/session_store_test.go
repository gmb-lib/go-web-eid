package webeidazugo

import (
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"

	webeid "github.com/gmb-lib/go-web-eid"
	"github.com/gmb-lib/go-web-eid/exceptions"
)

// The default store is built with Configuration.NonceTTL: the sweep that runs
// when another session stores a nonce drops one older than that, and only then.
func TestSessionStoreUsesConfiguredLifetime(t *testing.T) {
	tests := []struct {
		name string
		ttl  time.Duration
		kept bool
	}{
		{"lifetime passed", 5 * time.Millisecond, false},
		{"lifetime not passed", time.Hour, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := NewSessionStore(&Configuration{NonceTTL: tt.ttl})

			var putFirst, putSecond, getFirst error
			app := azugo.NewTestApp()
			app.Get("/", func(ctx *azugo.Context) {
				ctx.SetUserValue(sessionContextKey, "first")
				putFirst = store.Put(ctx, &webeid.ChallengeNonce{IssuedAt: time.Now()})

				time.Sleep(20 * time.Millisecond)

				ctx.SetUserValue(sessionContextKey, "second")
				putSecond = store.Put(ctx, &webeid.ChallengeNonce{IssuedAt: time.Now()})

				ctx.SetUserValue(sessionContextKey, "first")
				_, getFirst = store.GetAndRemove(ctx)
			})
			app.Start(t)
			t.Cleanup(app.Stop)

			resp, err := app.TestClient().Get("/")
			qt.Assert(t, qt.IsNil(err))
			defer fasthttp.ReleaseResponse(resp)
			qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))

			qt.Assert(t, qt.IsNil(putFirst))
			qt.Assert(t, qt.IsNil(putSecond))
			if tt.kept {
				qt.Check(t, qt.IsNil(getFirst))
			} else {
				qt.Check(t, qt.ErrorIs(getFirst, exceptions.ErrChallengeNonceNotFound))
			}
		})
	}
}
