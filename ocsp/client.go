package ocsp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	_ "crypto/sha1"   //nolint:gosec // SHA-1 is the standard OCSP CertID hash, not a security boundary
	_ "crypto/sha256" // a CertID in an answer may name a SHA-2 hash
	_ "crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"time"

	"github.com/gmb-lib/go-web-eid/exceptions"
)

// oidOCSPNonce is the OCSP nonce extension identifier (1.3.6.1.5.5.7.48.1.2).
var oidOCSPNonce = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 1, 2}

// oidSHA1 is the AlgorithmIdentifier OID for SHA-1, used in the OCSP CertID.
var oidSHA1 = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}

// Client sends an OCSP request for a certificate and returns the responder's
// raw response bytes. It is injectable so callers can supply custom transport
// (for example the Azugo context HTTP client).
type Client interface {
	// Do POSTs an application/ocsp-request body to responderURL and returns the
	// raw application/ocsp-response body.
	Do(ctx context.Context, responderURL string, request []byte, timeout time.Duration) ([]byte, error)
}

// HTTPClient is the default net/http-based OCSP transport. It does not follow
// redirects, so a responder address cannot lead the request elsewhere: a 3xx
// answer is an error.
type HTTPClient struct {
	// Transport is the underlying RoundTripper. If nil, http.DefaultTransport
	// is used.
	Transport http.RoundTripper
}

// maxResponseLen caps an answer; real ones, with their certificates, take a few
// kilobytes. An answer's signature is checked with the key sent in it, and the
// time that takes grows steeply with the size of the key.
const maxResponseLen = 32 << 10

// Do implements Client.
func (c *HTTPClient) Do(ctx context.Context, responderURL string, request []byte, timeout time.Duration) ([]byte, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, responderURL, bytes.NewReader(request))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/ocsp-request")
	httpReq.Header.Set("Accept", "application/ocsp-response")

	transport := c.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OCSP responder returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseLen+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxResponseLen {
		return nil, errResponseTooLarge
	}
	return body, nil
}

// certID is the ASN.1 CertID used inside an OCSP request.
type certID struct {
	HashAlgorithm  pkix.AlgorithmIdentifier
	IssuerNameHash []byte
	IssuerKeyHash  []byte
	SerialNumber   *big.Int
}

// request is the ASN.1 Request entry of a TBSRequest.
type request struct {
	Cert certID
}

// tbsRequest is the to-be-signed portion of an OCSP request.
type tbsRequest struct {
	RequestList       []request
	RequestExtensions []pkix.Extension `asn1:"explicit,tag:2,optional"`
}

// ocspRequest is the top-level OCSP request structure.
type ocspRequest struct {
	TBSRequest tbsRequest
}

// publicKeyInfo extracts the BIT STRING subjectPublicKey from a certificate's
// SubjectPublicKeyInfo, needed for the CertID issuerKeyHash.
type publicKeyInfo struct {
	Raw       asn1.RawContent
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// issuerHashes returns the two hashes by which a CertID names an issuer: of its
// subject name and of its public key.
func issuerHashes(issuer *x509.Certificate, hash crypto.Hash) (nameHash, keyHash []byte, err error) {
	var pki publicKeyInfo
	if _, err := asn1.Unmarshal(issuer.RawSubjectPublicKeyInfo, &pki); err != nil {
		return nil, nil, fmt.Errorf("parse issuer public key info: %w", err)
	}

	h := hash.New()
	h.Write(issuer.RawSubject)
	nameHash = h.Sum(nil)

	h.Reset()
	h.Write(pki.PublicKey.RightAlign())
	return nameHash, h.Sum(nil), nil
}

// buildRequest constructs an OCSP request for cert issued by issuer. When nonce
// is non-nil it is included, as it is, as the value of the nonce extension.
func buildRequest(cert, issuer *x509.Certificate, nonce []byte) ([]byte, error) {
	nameHash, keyHash, err := issuerHashes(issuer, crypto.SHA1)
	if err != nil {
		return nil, err
	}

	tbs := tbsRequest{
		RequestList: []request{{
			Cert: certID{
				HashAlgorithm:  pkix.AlgorithmIdentifier{Algorithm: oidSHA1},
				IssuerNameHash: nameHash,
				IssuerKeyHash:  keyHash,
				SerialNumber:   cert.SerialNumber,
			},
		}},
	}
	if nonce != nil {
		tbs.RequestExtensions = []pkix.Extension{{
			Id:    oidOCSPNonce,
			Value: nonce,
		}}
	}
	return asn1.Marshal(ocspRequest{TBSRequest: tbs})
}

// generateNonce returns a fresh 16-byte OCSP nonce.
func generateNonce() ([]byte, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return nonce, nil
}

// wrapOCSPError converts a low-level OCSP failure into the typed error.
func wrapOCSPError(err error) error {
	return exceptions.Wrap(exceptions.ErrOCSPRequestFailed, err)
}
