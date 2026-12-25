package webeidazugo

import (
	"crypto/x509"
	"time"

	"azugo.io/azugo"

	"github.com/gmb-lib/go-web-eid/certificate"
)

// timeNow is the clock used for nonce-expiry checks; a variable so tests can
// override it.
var timeNow = time.Now

// subjectContextKey is the per-request user-value key of the validated subject.
const subjectContextKey = "webeid.subject"

// SubjectFromContext returns the card holder validated by POST /auth/login or
// /auth/validate on this request, for middleware that wraps the handlers. It
// reports false when the request validated none.
//
// The holder is deliberately not the request's user: the framework writes the
// user's ID into every later log line of the request, and here that ID would be
// a national identity code. ctx.User() stays whoever the router's own
// authentication set.
func SubjectFromContext(ctx *azugo.Context) (SubjectResponse, bool) {
	s, ok := ctx.UserValue(subjectContextKey).(SubjectResponse)

	return s, ok
}

func setSubject(ctx *azugo.Context, s SubjectResponse) {
	ctx.SetUserValue(subjectContextKey, s)
}

// subjectFromCertificate extracts the validated subject fields into the
// response DTO. Missing optional fields are left empty.
func subjectFromCertificate(cert *x509.Certificate) SubjectResponse {
	var s SubjectResponse
	if cn, err := certificate.SubjectCN(cert); err == nil {
		s.CommonName = cn
	}
	if id, err := certificate.SubjectIDCode(cert); err == nil {
		s.IDCode = id
	}
	if cc, err := certificate.SubjectCountryCode(cert); err == nil {
		s.CountryCode = cc
	}
	if gn, err := certificate.SubjectGivenName(cert); err == nil {
		s.GivenName = gn
	}
	if sn, err := certificate.SubjectSurname(cert); err == nil {
		s.Surname = sn
	}
	return s
}
