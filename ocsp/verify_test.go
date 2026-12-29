package ocsp

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gmb-lib/go-web-eid/exceptions"
	"github.com/go-quicktest/qt"
	xocsp "golang.org/x/crypto/ocsp"
)

// funcClient answers a request with what the function makes of it.
type funcClient func(request []byte) []byte

func (f funcClient) Do(_ context.Context, _ string, request []byte, _ time.Duration) ([]byte, error) {
	return f(request), nil
}

// party is a certificate with its key.
type party struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// newParty makes a certificate signed by parent, or self-signed when parent is
// nil. change, when given, edits the template.
func newParty(t *testing.T, parent *party, serial int64, change func(*x509.Certificate)) *party {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	qt.Assert(t, qt.IsNil(err))
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "party " + big.NewInt(serial).String()},
		NotBefore:             time.Now().Add(-72 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
	}
	if change != nil {
		change(tmpl)
	}
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, key.Public(), signerKey)
	qt.Assert(t, qt.IsNil(err))
	cert, err := x509.ParseCertificate(der)
	qt.Assert(t, qt.IsNil(err))
	return &party{cert: cert, key: key}
}

// reissued is a new certificate of the same authority: its name and its key.
func reissued(t *testing.T, ca *party) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      ca.cert.Subject,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),

		BasicConstraintsValid: true,
	}
	isCA(tmpl)
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, ca.key.Public(), ca.key)
	qt.Assert(t, qt.IsNil(err))
	cert, err := x509.ParseCertificate(der)
	qt.Assert(t, qt.IsNil(err))
	return cert
}

func isCA(c *x509.Certificate) {
	c.IsCA = true
	c.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature
}

func usage(u ...x509.ExtKeyUsage) func(*x509.Certificate) {
	return func(c *x509.Certificate) { c.ExtKeyUsage = u }
}

// scene is a made authority, another one, and a certificate to ask about.
type scene struct {
	ca, otherCA, leaf *party
}

func newScene(t *testing.T) *scene {
	t.Helper()
	ca := newParty(t, nil, 1, isCA)
	return &scene{
		ca:      ca,
		otherCA: newParty(t, nil, 2, isCA),
		leaf: newParty(t, ca, 42, func(c *x509.Certificate) {
			c.OCSPServer = []string{"http://ocsp.example/"}
		}),
	}
}

type testRevoked struct {
	RevocationTime time.Time `asn1:"generalized"`
}

type testSingle struct {
	CertID     certID
	Good       asn1.Flag        `asn1:"tag:0,optional"`
	Revoked    testRevoked      `asn1:"tag:1,optional"`
	Unknown    asn1.Flag        `asn1:"tag:2,optional"`
	ThisUpdate time.Time        `asn1:"generalized"`
	NextUpdate time.Time        `asn1:"generalized,explicit,tag:0,optional"`
	Extensions []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

type testResponseData struct {
	ResponderID asn1.RawValue
	ProducedAt  time.Time `asn1:"generalized"`
	Responses   []testSingle
	Extensions  []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

type testBasic struct {
	TBS                asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          asn1.BitString
	Certificates       []asn1.RawValue `asn1:"explicit,tag:0,optional"`
}

type testResponseBytes struct {
	Type     asn1.ObjectIdentifier
	Response []byte
}

type testResponse struct {
	Status   asn1.Enumerated
	Response testResponseBytes `asn1:"explicit,tag:0"`
}

var testHashOIDs = map[crypto.Hash]asn1.ObjectIdentifier{
	crypto.SHA1:   oidSHA1,
	crypto.SHA256: {2, 16, 840, 1, 101, 3, 4, 2, 1},
}

// single is one fresh entry about the certificate with serial, issued by issuer.
func single(t *testing.T, issuer *x509.Certificate, serial *big.Int, status int, hash crypto.Hash) testSingle {
	t.Helper()
	nameHash, keyHash, err := issuerHashes(issuer, hash)
	qt.Assert(t, qt.IsNil(err))
	now := time.Now().UTC()
	s := testSingle{
		CertID: certID{
			HashAlgorithm:  pkix.AlgorithmIdentifier{Algorithm: testHashOIDs[hash]},
			IssuerNameHash: nameHash,
			IssuerKeyHash:  keyHash,
			SerialNumber:   serial,
		},
		ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(time.Hour),
	}
	switch status {
	case xocsp.Good:
		s.Good = true
	case xocsp.Revoked:
		s.Revoked = testRevoked{RevocationTime: now.Add(-2 * time.Hour)}
	default:
		s.Unknown = true
	}
	return s
}

// good is the fresh "good" entry about the scene's certificate.
func (s *scene) good(t *testing.T) testSingle {
	t.Helper()
	return single(t, s.ca.cert, s.leaf.cert.SerialNumber, xocsp.Good, crypto.SHA1)
}

// answer is what a test responder signs and sends.
type answer struct {
	entries    []testSingle
	extensions []pkix.Extension // responseExtensions
	signer     *party
	sent       *x509.Certificate // the certificate put into the answer
	tamper     bool              // change the signed bytes after signing
}

func (a answer) encode(t *testing.T) []byte {
	t.Helper()
	tbs, err := asn1.Marshal(testResponseData{
		ResponderID: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: a.signer.cert.RawSubject},
		ProducedAt:  time.Now().UTC(),
		Responses:   a.entries,
		Extensions:  a.extensions,
	})
	qt.Assert(t, qt.IsNil(err))

	digest := sha256.Sum256(tbs)
	signature, err := ecdsa.SignASN1(rand.Reader, a.signer.key, digest[:])
	qt.Assert(t, qt.IsNil(err))

	if a.tamper {
		// The last digit of the last time, ahead of its "Z": still a valid time.
		tbs[len(tbs)-2] ^= 1
	}

	basic := testBasic{
		TBS:                asn1.RawValue{FullBytes: tbs},
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}},
		Signature:          asn1.BitString{Bytes: signature, BitLength: 8 * len(signature)},
	}
	if a.sent != nil {
		basic.Certificates = []asn1.RawValue{{FullBytes: a.sent.Raw}}
	}
	basicDER, err := asn1.Marshal(basic)
	qt.Assert(t, qt.IsNil(err))

	der, err := asn1.Marshal(testResponse{Response: testResponseBytes{
		Type:     asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 1},
		Response: basicDER,
	}})
	qt.Assert(t, qt.IsNil(err))
	return der
}

// sentNonce returns the value of the nonce extension of a request.
func sentNonce(t *testing.T, der []byte) []byte {
	t.Helper()
	var req ocspRequest
	_, err := asn1.Unmarshal(der, &req)
	qt.Assert(t, qt.IsNil(err))
	for _, ext := range req.TBSRequest.RequestExtensions {
		if ext.Id.Equal(oidOCSPNonce) {
			return ext.Value
		}
	}
	return nil
}

func nonceExtension(value []byte) []pkix.Extension {
	return []pkix.Extension{{Id: oidOCSPNonce, Value: value}}
}

// checkResult asserts the outcome of a check: nil, revoked, or a failed request
// whose cause is want.
func checkResult(t *testing.T, err, want error) {
	t.Helper()
	switch {
	case want == nil:
		qt.Check(t, qt.IsNil(err))
	case errors.Is(want, exceptions.ErrCertificateRevoked):
		qt.Check(t, qt.ErrorIs(err, want))
	default:
		var typed *exceptions.Error
		qt.Assert(t, qt.IsTrue(errors.As(err, &typed)))
		qt.Check(t, qt.Equals(typed.Code, exceptions.ErrOCSPRequestFailed.Code))
		qt.Check(t, qt.ErrorIs(err, want))
	}
}

func TestCheckAnswer(t *testing.T) {
	// byIssuer is an answer signed with the issuer's own key.
	byIssuer := func(s *scene, entries ...testSingle) answer {
		return answer{entries: entries, signer: s.ca}
	}
	// delegated is a good answer signed by, and carrying, a certificate that
	// parent issued.
	delegated := func(t *testing.T, s *scene, parent *party, change func(*x509.Certificate)) answer {
		t.Helper()
		responder := newParty(t, parent, 7, change)
		return answer{entries: []testSingle{s.good(t)}, signer: responder, sent: responder.cert}
	}
	// otherSerial is an entry about another certificate of the same issuer.
	otherSerial := func(t *testing.T, s *scene, status int) testSingle {
		t.Helper()
		return single(t, s.ca.cert, big.NewInt(43), status, crypto.SHA1)
	}
	expiredAgo := func(d time.Duration) func(*x509.Certificate) {
		return func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
			c.NotAfter = time.Now().Add(-d)
		}
	}

	tests := []struct {
		name  string
		build func(t *testing.T, s *scene) answer
		want  error
	}{
		{name: "signed by the issuer", build: func(t *testing.T, s *scene) answer {
			return byIssuer(s, s.good(t))
		}},
		{name: "signed by the issuer, its certificate sent", build: func(t *testing.T, s *scene) answer {
			a := byIssuer(s, s.good(t))
			a.sent = s.ca.cert
			return a
		}},
		{name: "signed by the issuer, its reissued certificate sent", build: func(t *testing.T, s *scene) answer {
			a := byIssuer(s, s.good(t))
			a.sent = reissued(t, s.ca)
			return a
		}},
		{name: "responder for OCSP signing that bears the issuer's name", build: func(t *testing.T, s *scene) answer {
			return delegated(t, s, s.ca, func(c *x509.Certificate) {
				c.Subject = s.ca.cert.Subject
				c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
			})
		}},
		{name: "the genuine responder's certificate sent, signed by another", want: errResponseInvalid, build: func(t *testing.T, s *scene) answer {
			a := delegated(t, s, s.ca, usage(x509.ExtKeyUsageOCSPSigning))
			a.signer = s.otherCA
			return a
		}},
		{name: "the issuer's certificate sent, signed by another", want: errResponseInvalid, build: func(t *testing.T, s *scene) answer {
			a := byIssuer(s, s.good(t))
			a.signer, a.sent = s.otherCA, s.ca.cert
			return a
		}},
		{name: "our serial number under another issuer, ours under another number", want: errCertIDMismatch, build: func(t *testing.T, s *scene) answer {
			return byIssuer(s, otherSerial(t, s, xocsp.Good),
				single(t, s.otherCA.cert, s.leaf.cert.SerialNumber, xocsp.Good, crypto.SHA1))
		}},
		{name: "older than its age allows, with no end stated", want: errThisUpdateTooOld, build: func(t *testing.T, s *scene) answer {
			e := s.good(t)
			e.ThisUpdate, e.NextUpdate = time.Now().UTC().Add(-18*time.Minute), time.Time{}
			return byIssuer(s, e)
		}},
		{name: "as old as its age allows, with no end stated", build: func(t *testing.T, s *scene) answer {
			e := s.good(t)
			e.ThisUpdate, e.NextUpdate = time.Now().UTC().Add(-16*time.Minute), time.Time{}
			return byIssuer(s, e)
		}},
		{name: "from the future", want: errThisUpdateInFuture, build: func(t *testing.T, s *scene) answer {
			e := s.good(t)
			e.ThisUpdate = time.Now().UTC().Add(16 * time.Minute)
			return byIssuer(s, e)
		}},
		{name: "about another serial number", want: errResponseInvalid, build: func(t *testing.T, s *scene) answer {
			return byIssuer(s, otherSerial(t, s, xocsp.Good))
		}},
		{name: "another issuer name hash", want: errCertIDMismatch, build: func(t *testing.T, s *scene) answer {
			e := s.good(t)
			e.CertID.IssuerNameHash = single(t, s.otherCA.cert, big.NewInt(42), xocsp.Good, crypto.SHA1).CertID.IssuerNameHash
			return byIssuer(s, e)
		}},
		{name: "another issuer key hash", want: errCertIDMismatch, build: func(t *testing.T, s *scene) answer {
			e := s.good(t)
			e.CertID.IssuerKeyHash = single(t, s.otherCA.cert, big.NewInt(42), xocsp.Good, crypto.SHA1).CertID.IssuerKeyHash
			return byIssuer(s, e)
		}},
		{name: "several entries, the second one good", build: func(t *testing.T, s *scene) answer {
			return byIssuer(s, otherSerial(t, s, xocsp.Revoked), s.good(t))
		}},
		{name: "several entries, the second one revoked", want: exceptions.ErrCertificateRevoked, build: func(t *testing.T, s *scene) answer {
			return byIssuer(s, otherSerial(t, s, xocsp.Good),
				single(t, s.ca.cert, s.leaf.cert.SerialNumber, xocsp.Revoked, crypto.SHA1))
		}},
		{name: "CertID hashed with SHA-256", build: func(t *testing.T, s *scene) answer {
			return byIssuer(s, single(t, s.ca.cert, s.leaf.cert.SerialNumber, xocsp.Good, crypto.SHA256))
		}},
		{name: "responder for OCSP signing", build: func(t *testing.T, s *scene) answer {
			return delegated(t, s, s.ca, usage(x509.ExtKeyUsageOCSPSigning))
		}},
		{name: "responder expired within the skew", build: func(t *testing.T, s *scene) answer {
			return delegated(t, s, s.ca, expiredAgo(5*time.Minute))
		}},
		{name: "responder expired", want: errResponderNotValidNow, build: func(t *testing.T, s *scene) answer {
			return delegated(t, s, s.ca, expiredAgo(24*time.Hour))
		}},
		{name: "responder not yet valid", want: errResponderNotValidNow, build: func(t *testing.T, s *scene) answer {
			return delegated(t, s, s.ca, func(c *x509.Certificate) {
				c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}
				c.NotBefore = time.Now().Add(time.Hour)
			})
		}},
		{name: "responder for server authentication", want: errResponderNotAuthorized, build: func(t *testing.T, s *scene) answer {
			return delegated(t, s, s.ca, usage(x509.ExtKeyUsageServerAuth))
		}},
		{name: "responder with no extended key usage", want: errResponderNotAuthorized, build: func(t *testing.T, s *scene) answer {
			return delegated(t, s, s.ca, nil)
		}},
		{name: "responder for any usage", want: errResponderNotAuthorized, build: func(t *testing.T, s *scene) answer {
			return delegated(t, s, s.ca, usage(x509.ExtKeyUsageAny))
		}},
		{name: "responder of another authority", want: errResponderNotIssued, build: func(t *testing.T, s *scene) answer {
			return delegated(t, s, s.otherCA, usage(x509.ExtKeyUsageOCSPSigning))
		}},
		{name: "signed bytes changed", want: errResponseSignature, build: func(t *testing.T, s *scene) answer {
			a := byIssuer(s, s.good(t))
			a.tamper = true
			return a
		}},
		{name: "revoked", want: exceptions.ErrCertificateRevoked, build: func(t *testing.T, s *scene) answer {
			return byIssuer(s, single(t, s.ca.cert, s.leaf.cert.SerialNumber, xocsp.Revoked, crypto.SHA1))
		}},
		{name: "unknown", want: errUnknownStatus, build: func(t *testing.T, s *scene) answer {
			return byIssuer(s, single(t, s.ca.cert, s.leaf.cert.SerialNumber, xocsp.Unknown, crypto.SHA1))
		}},
		{name: "stale", want: errResponseExpired, build: func(t *testing.T, s *scene) answer {
			e := s.good(t)
			e.ThisUpdate = time.Now().Add(-48 * time.Hour).UTC()
			e.NextUpdate = time.Now().Add(-24 * time.Hour).UTC()
			return byIssuer(s, e)
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newScene(t)
			response := tc.build(t, s).encode(t)
			checker := NewChecker(Options{Client: funcClient(func([]byte) []byte { return response })})
			checkResult(t, checker.Check(context.Background(), s.leaf.cert, s.ca.cert), tc.want)
		})
	}
}

// The issuer is an intermediate here, and sends its own certificate along.
func TestCheckIssuerCertificateSentByIntermediate(t *testing.T) {
	root := newParty(t, nil, 1, isCA)
	ca := newParty(t, root, 2, isCA)
	leaf := newParty(t, ca, 42, func(c *x509.Certificate) {
		c.OCSPServer = []string{"http://ocsp.example/"}
	})
	response := answer{
		entries: []testSingle{single(t, ca.cert, leaf.cert.SerialNumber, xocsp.Good, crypto.SHA1)},
		signer:  ca,
		sent:    ca.cert,
	}.encode(t)

	checker := NewChecker(Options{Client: funcClient(func([]byte) []byte { return response })})
	qt.Check(t, qt.IsNil(checker.Check(context.Background(), leaf.cert, ca.cert)))
}

func TestCheckAnswerNonce(t *testing.T) {
	// another is a well-formed nonce that was never sent.
	another, err := asn1.Marshal(make([]byte, 16))
	qt.Assert(t, qt.IsNil(err))

	tests := []struct {
		name     string
		response func(sent []byte) []pkix.Extension // responseExtensions
		single   func(sent []byte) []pkix.Extension // singleExtensions
		disabled bool
		want     error
	}{
		{name: "no nonce"},
		{name: "the sent one in responseExtensions", response: nonceExtension},
		{name: "the sent one in singleExtensions", single: nonceExtension},
		{name: "another one in responseExtensions", want: errNonceMismatch,
			response: func([]byte) []pkix.Extension { return nonceExtension(another) }},
		{name: "another one in singleExtensions", want: errNonceMismatch,
			single: func([]byte) []pkix.Extension { return nonceExtension(another) }},
		{name: "right in one place, wrong in the other", want: errNonceMismatch, response: nonceExtension,
			single: func([]byte) []pkix.Extension { return nonceExtension(another) }},
		{name: "none sent, nothing compared", disabled: true,
			response: func([]byte) []pkix.Extension { return nonceExtension(another) }},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newScene(t)
			opts := Options{Client: funcClient(func(request []byte) []byte {
				sent := sentNonce(t, request)
				a := answer{entries: []testSingle{s.good(t)}, signer: s.ca}
				if tc.response != nil {
					a.extensions = tc.response(sent)
				}
				if tc.single != nil {
					a.entries[0].Extensions = tc.single(sent)
				}
				return a.encode(t)
			})}
			if tc.disabled {
				opts.NonceDisabledURLs = []string{"http://ocsp.example/"}
			}
			checkResult(t, NewChecker(opts).Check(context.Background(), s.leaf.cert, s.ca.cert), tc.want)
		})
	}
}

func TestRequestNonceIsOctetString(t *testing.T) {
	s := newScene(t)
	var value []byte
	checker := NewChecker(Options{Client: funcClient(func(request []byte) []byte {
		value = sentNonce(t, request)
		return answer{entries: []testSingle{s.good(t)}, signer: s.ca}.encode(t)
	})})
	qt.Assert(t, qt.IsNil(checker.Check(context.Background(), s.leaf.cert, s.ca.cert)))

	var nonce []byte
	rest, err := asn1.Unmarshal(value, &nonce)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(len(rest), 0))
	qt.Check(t, qt.Equals(len(nonce), 16))
}

func TestCheckDesignatedResponder(t *testing.T) {
	ocspSigning := usage(x509.ExtKeyUsageOCSPSigning)

	tests := []struct {
		name string
		// build returns the named certificate, nil for a service known by its
		// URL only, and the signer and sent certificate of the answer.
		build func(t *testing.T, s *scene) (named *x509.Certificate, signer *party, sent *x509.Certificate)
		want  error
	}{
		{name: "self-signed, sent along", build: func(t *testing.T, _ *scene) (*x509.Certificate, *party, *x509.Certificate) {
			r := newParty(t, nil, 9, ocspSigning)
			return r.cert, r, r.cert
		}},
		{name: "self-signed, not sent", build: func(t *testing.T, _ *scene) (*x509.Certificate, *party, *x509.Certificate) {
			r := newParty(t, nil, 9, ocspSigning)
			return r.cert, r, nil
		}},
		{name: "issued by another authority, sent along", build: func(t *testing.T, s *scene) (*x509.Certificate, *party, *x509.Certificate) {
			r := newParty(t, s.otherCA, 9, ocspSigning)
			return r.cert, r, r.cert
		}},
		{name: "signed by a certificate the named one issued", want: errResponderNotDesignated,
			build: func(t *testing.T, _ *scene) (*x509.Certificate, *party, *x509.Certificate) {
				named := newParty(t, nil, 9, isCA)
				child := newParty(t, named, 10, ocspSigning)
				return named.cert, child, child.cert
			}},
		{name: "signed by the card's issuer", want: errResponseSignature,
			build: func(t *testing.T, s *scene) (*x509.Certificate, *party, *x509.Certificate) {
				return newParty(t, nil, 9, ocspSigning).cert, s.ca, nil
			}},
		{name: "signed by the card's issuer, its certificate sent", want: errResponderNotDesignated,
			build: func(t *testing.T, s *scene) (*x509.Certificate, *party, *x509.Certificate) {
				return newParty(t, nil, 9, ocspSigning).cert, s.ca, s.ca.cert
			}},
		{name: "URL only, signed by the issuer", build: func(_ *testing.T, s *scene) (*x509.Certificate, *party, *x509.Certificate) {
			return nil, s.ca, nil
		}},
		{name: "URL only, responder for server authentication", want: errResponderNotAuthorized,
			build: func(t *testing.T, s *scene) (*x509.Certificate, *party, *x509.Certificate) {
				r := newParty(t, s.ca, 9, usage(x509.ExtKeyUsageServerAuth))
				return nil, r, r.cert
			}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newScene(t)
			named, signer, sent := tc.build(t, s)
			response := answer{entries: []testSingle{s.good(t)}, signer: signer, sent: sent}.encode(t)
			checker := NewChecker(Options{
				Client: funcClient(func([]byte) []byte { return response }),
				Designated: &DesignatedServiceConfiguration{
					URL:                  "http://designated.example/",
					ResponderCertificate: named,
				},
			})
			checkResult(t, checker.Check(context.Background(), s.leaf.cert, s.ca.cert), tc.want)
		})
	}
}

func TestHTTPClientDoesNotFollowRedirects(t *testing.T) {
	s := newScene(t)
	response := answer{entries: []testSingle{s.good(t)}, signer: s.ca}.encode(t)

	var followed atomic.Int32
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		followed.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write(response)
	}))
	t.Cleanup(second.Close)
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, second.URL, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(first.Close)

	checker := NewChecker(Options{Designated: &DesignatedServiceConfiguration{URL: first.URL}})
	err := checker.Check(context.Background(), s.leaf.cert, s.ca.cert)

	qt.Check(t, qt.ErrorMatches(err, `.*OCSP responder returned HTTP 307`))
	qt.Check(t, qt.Equals(followed.Load(), int32(0)))
}

func TestHTTPClientRefusesALongAnswer(t *testing.T) {
	for _, tt := range []struct {
		length int
		want   error
	}{{maxResponseLen, nil}, {maxResponseLen + 1, errResponseTooLarge}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(make([]byte, tt.length))
		}))
		body, err := (&HTTPClient{}).Do(context.Background(), srv.URL, nil, time.Second)
		srv.Close()
		if tt.want != nil {
			qt.Check(t, qt.ErrorIs(err, tt.want))
			continue
		}
		qt.Check(t, qt.IsNil(err))
		qt.Check(t, qt.Equals(len(body), tt.length))
	}
}
