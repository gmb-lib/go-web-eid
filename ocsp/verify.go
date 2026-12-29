package ocsp

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"slices"
	"time"

	xocsp "golang.org/x/crypto/ocsp"
)

// responseData reads again, from the signed bytes of an answer, the parts that
// x/crypto does not expose. Elements left out at the end of a SEQUENCE are
// skipped by encoding/asn1.
type responseData struct {
	Version     int `asn1:"optional,default:0,explicit,tag:0"`
	ResponderID asn1.RawValue
	ProducedAt  time.Time `asn1:"generalized"`
	Responses   []responseEntry
	Extensions  []pkix.Extension `asn1:"explicit,tag:1,optional"`
}

// responseEntry is the start of a SingleResponse: the certificate it is about.
type responseEntry struct {
	CertID certID
}

// parseAndVerify reads the answer about cert and verifies who signed it. named
// is the certificate of a designated responder, or nil.
func (c *Checker) parseAndVerify(respBytes []byte, cert, issuer, named *x509.Certificate) (*xocsp.Response, error) {
	// No issuer is given to the parser: it then verifies the signature only
	// against a certificate sent in the answer, and verifySigner does the rest.
	resp, err := xocsp.ParseResponseForCert(respBytes, cert, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errResponseInvalid, err)
	}
	if err := c.verifySigner(resp, issuer, named); err != nil {
		return nil, err
	}
	return resp, nil
}

// verifySigner accepts a signature only from:
//   - the named responder certificate, when there is one, and nothing else;
//   - otherwise the issuer itself, or a certificate sent in the answer that the
//     issuer signed for OCSP signing and that is valid now.
func (c *Checker) verifySigner(resp *xocsp.Response, issuer, named *x509.Certificate) error {
	sent := resp.Certificate
	if named != nil {
		if sent != nil && !sent.Equal(named) {
			return errResponderNotDesignated
		}
		return checkSignature(resp, named)
	}
	if sent == nil || sameAuthority(sent, issuer) {
		return checkSignature(resp, issuer)
	}

	// The parser has verified the answer's signature with the sent certificate.
	if err := issuer.CheckSignature(sent.SignatureAlgorithm, sent.RawTBSCertificate, sent.Signature); err != nil {
		return fmt.Errorf("%w: %w", errResponderNotIssued, err)
	}
	if !slices.Contains(sent.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) {
		return errResponderNotAuthorized
	}
	now, skew := c.opts.Now(), c.opts.AllowedResponseTimeSkew
	if now.Before(sent.NotBefore.Add(-skew)) || now.After(sent.NotAfter.Add(skew)) {
		return errResponderNotValidNow
	}
	return nil
}

// sameAuthority reports whether two certificates are of one authority: the same
// name and the same key. An authority may have its certificate issued again.
func sameAuthority(a, b *x509.Certificate) bool {
	return bytes.Equal(a.RawSubject, b.RawSubject) && bytes.Equal(a.RawSubjectPublicKeyInfo, b.RawSubjectPublicKeyInfo)
}

// checkSignature verifies the answer's signature with the signer's key.
func checkSignature(resp *xocsp.Response, signer *x509.Certificate) error {
	if err := resp.CheckSignatureFrom(signer); err != nil {
		return fmt.Errorf("%w: %w", errResponseSignature, err)
	}
	return nil
}

// matchIssuer checks that the entry the parser picked by serial number names
// this issuer, and returns the answer's responseExtensions.
func matchIssuer(resp *xocsp.Response, issuer *x509.Certificate) ([]pkix.Extension, error) {
	var data responseData
	if _, err := asn1.Unmarshal(resp.TBSResponseData, &data); err != nil {
		return nil, fmt.Errorf("%w: %w", errResponseInvalid, err)
	}
	nameHash, keyHash, err := issuerHashes(issuer, resp.IssuerHash)
	if err != nil {
		return nil, err
	}
	// The first entry with the serial number is the one the parser picked.
	for _, entry := range data.Responses {
		if entry.CertID.SerialNumber.Cmp(resp.SerialNumber) != 0 {
			continue
		}
		if !bytes.Equal(entry.CertID.IssuerNameHash, nameHash) || !bytes.Equal(entry.CertID.IssuerKeyHash, keyHash) {
			return nil, errCertIDMismatch
		}
		return data.Extensions, nil
	}
	return nil, errCertIDMismatch
}

// checkNonce refuses an answer holding a nonce extension whose value is not the
// one that was sent. An answer with no nonce at all is accepted, because not
// every responder returns it; what bounds the replay of such an answer is its
// age: AllowedResponseTimeSkew plus MaxResponseThisUpdateAge, 17 minutes by
// default.
func checkNonce(sent []byte, lists ...[]pkix.Extension) error {
	for _, list := range lists {
		for _, ext := range list {
			if ext.Id.Equal(oidOCSPNonce) && !bytes.Equal(ext.Value, sent) {
				return errNonceMismatch
			}
		}
	}
	return nil
}
