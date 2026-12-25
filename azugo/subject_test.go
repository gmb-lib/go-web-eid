package webeidazugo

import (
	"encoding/json"
	"fmt"
	"testing"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

// The validated card holder reaches wrapping middleware through
// SubjectFromContext and never becomes the request's user, so no later log line
// of the request names them.
func TestValidateKeepsCardHolderOutOfUserAndLogs(t *testing.T) {
	pki := newAzugoPKI(t)
	h, err := New(testConfig(t, pki.writeCABundle(t)))
	qt.Assert(t, qt.IsNil(err))

	var (
		userID  string
		subject SubjectResponse
		found   bool
	)

	app := azugo.NewTestApp()
	app.Use(func(next azugo.RequestHandler) azugo.RequestHandler {
		return func(ctx *azugo.Context) {
			next(ctx)

			if u := ctx.User(); u != nil && u.Authorized() {
				userID = u.ID()
			}
			subject, found = SubjectFromContext(ctx)
			ctx.Log().Info("after the handler")
		}
	})
	qt.Assert(t, qt.IsNil(h.Bind(app.App)))
	app.Start(t)
	t.Cleanup(app.Stop)
	// Start sets up the app's own logger, so the observer goes in after it.
	core, logs := observer.New(zap.DebugLevel)
	qt.Assert(t, qt.IsNil(app.ReplaceLogger(zap.New(core))))

	nonce := "a-nonce-the-caller-issued-for-this-sign-in-0123"
	resp, err := app.TestClient().PostJSON("/auth/validate",
		ValidateRequest{AuthToken: pki.signToken(t, testOrigin, nonce), Nonce: nonce})
	qt.Assert(t, qt.IsNil(err))
	defer fasthttp.ReleaseResponse(resp)
	qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))

	body, err := resp.BodyUncompressed()
	qt.Assert(t, qt.IsNil(err))
	var out SubjectResponse
	qt.Assert(t, qt.IsNil(json.Unmarshal(body, &out)))
	qt.Check(t, qt.Equals(out.IDCode, "PNOEE-"+testIDCodeEE()))

	qt.Check(t, qt.IsTrue(found))
	qt.Check(t, qt.Equals(subject.IDCode, "PNOEE-"+testIDCodeEE()))
	qt.Check(t, qt.Equals(userID, ""))

	qt.Assert(t, qt.Equals(logs.FilterMessage("after the handler").Len(), 1))
	for _, e := range logs.All() {
		line := fmt.Sprint(e.Message, e.ContextMap())
		qt.Check(t, qt.Not(qt.StringContains(line, testIDCodeEE())))
	}
}
