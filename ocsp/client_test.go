package ocsp

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"

	"github.com/go-quicktest/qt"
)

func TestGenerateNonceLength(t *testing.T) {
	n1, err := generateNonce()
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(len(n1), 16))

	n2, err := generateNonce()
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsFalse(string(n1) == string(n2)))
}

func TestBuildRequestRoundTrips(t *testing.T) {
	pki := newOCSPPKI(t)
	nonce := []byte{1, 2, 3, 4}

	der, err := buildRequest(pki.leaf, pki.caCert, nonce)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.IsTrue(len(der) > 0))

	// The DER must be a well-formed structure that unmarshals back.
	var req ocspRequest
	rest, err := asn1.Unmarshal(der, &req)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(len(rest), 0))
	qt.Assert(t, qt.Equals(len(req.TBSRequest.RequestExtensions), 1))
	qt.Check(t, qt.IsTrue(req.TBSRequest.RequestExtensions[0].Id.Equal(oidOCSPNonce)))
}

func TestBuildRequestWithoutNonce(t *testing.T) {
	pki := newOCSPPKI(t)
	der, err := buildRequest(pki.leaf, pki.caCert, nil)
	qt.Assert(t, qt.IsNil(err))

	var req ocspRequest
	_, err = asn1.Unmarshal(der, &req)
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(len(req.TBSRequest.RequestExtensions), 0))
}

func TestCheckNonce(t *testing.T) {
	sent := []byte{7, 7}
	other := pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3}, Value: []byte{9}}
	same := pkix.Extension{Id: oidOCSPNonce, Value: []byte{7, 7}}
	wrong := pkix.Extension{Id: oidOCSPNonce, Value: []byte{7, 8}}

	// The nonce is picked out among other extensions, in every list.
	qt.Check(t, qt.IsNil(checkNonce(sent, []pkix.Extension{other, same}, []pkix.Extension{same})))
	qt.Check(t, qt.ErrorIs(checkNonce(sent, []pkix.Extension{other, wrong}), errNonceMismatch))
	qt.Check(t, qt.ErrorIs(checkNonce(sent, []pkix.Extension{same}, []pkix.Extension{wrong}), errNonceMismatch))
	qt.Check(t, qt.ErrorIs(checkNonce(sent, []pkix.Extension{same, wrong}), errNonceMismatch))

	// No nonce at all is accepted.
	qt.Check(t, qt.IsNil(checkNonce(sent, []pkix.Extension{other}, nil)))
}
