package ocsp

import "errors"

// Sentinel errors describing OCSP failure causes. They are wrapped into the
// typed exceptions.ErrOCSPRequestFailed / ErrCertificateRevoked errors before
// reaching the caller, so they are used for server-side logging only.
var (
	errResponseTooLarge       = errors.New("OCSP response is too large")
	errResponseInvalid        = errors.New("OCSP response cannot be accepted")
	errResponseSignature      = errors.New("OCSP response signature does not verify")
	errResponderNotDesignated = errors.New("OCSP response is not signed by the designated responder")
	errResponderNotIssued     = errors.New("OCSP responder certificate is not signed by the issuer")
	errResponderNotAuthorized = errors.New("OCSP responder certificate is not for OCSP signing")
	errResponderNotValidNow   = errors.New("OCSP responder certificate is not valid now")
	errCertIDMismatch         = errors.New("OCSP response is about a certificate of another issuer")

	errNonceMismatch      = errors.New("OCSP response nonce does not match request")
	errUnknownStatus      = errors.New("OCSP responder returned unknown certificate status")
	errThisUpdateInFuture = errors.New("OCSP response thisUpdate is in the future")
	errResponseExpired    = errors.New("OCSP response nextUpdate has passed")
	errThisUpdateTooOld   = errors.New("OCSP response thisUpdate is too old")
)
