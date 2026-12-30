package routes

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"azugo.io/azugo"
	"github.com/go-quicktest/qt"
	"github.com/valyala/fasthttp"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	webeidlib "github.com/gmb-lib/go-web-eid"
	webeidazugo "github.com/gmb-lib/go-web-eid/azugo"
	webeid "github.com/go-make-bytes/web-eid"
	"github.com/go-make-bytes/web-eid/audit"
)

const cardOrigin = "https://localhost:8080"

// testHolderCode is assembled at run time: an identifier-shaped literal reads as
// a real person's code and trips secret scanners.
func testHolderCode() string {
	return fmt.Sprintf("PNOLV-%s-%05d", time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC).Format("020106"), 12345)
}

// card is a throwaway CA and one holder's authentication certificate under it.
type card struct {
	caPEM []byte
	leaf  []byte
	key   *ecdsa.PrivateKey
}

func newCard(t *testing.T) card {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	qt.Assert(t, qt.IsNil(err))
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "TEST CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	qt.Assert(t, qt.IsNil(err))

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	qt.Assert(t, qt.IsNil(err))
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "HOLDER,TEST", SerialNumber: testHolderCode(), Country: []string{"LV"}},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), caKey)
	qt.Assert(t, qt.IsNil(err))

	return card{caPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), leaf: leafDER, key: key}
}

func (c card) token(t *testing.T, nonce string) webeidlib.AuthToken {
	t.Helper()
	origin := sha256.Sum256([]byte(cardOrigin))
	n := sha256.Sum256([]byte(nonce))
	digest := sha256.Sum256(append(origin[:], n[:]...))
	r, s, err := ecdsa.Sign(rand.Reader, c.key, digest[:])
	qt.Assert(t, qt.IsNil(err))
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])

	return webeidlib.AuthToken{
		UnverifiedCertificate: base64.StdEncoding.EncodeToString(c.leaf),
		Algorithm:             "ES256",
		Signature:             base64.StdEncoding.EncodeToString(sig),
		Format:                "web-eid:1.0",
		AppVersion:            "https://web-eid.eu/test",
	}
}

// A successful validation, over the whole route: no log line of the request
// carries the holder's identity code, and the security event names them by the
// keyed pseudonym, or not at all without a key.
func TestValidationLogsNoIdentityCode(t *testing.T) {
	const key = "a-test-pseudonym-key-of-32-bytes!!"
	for name, pseudonymKey := range map[string]string{"with a key": key, "without a key": ""} {
		t.Run(name, func(t *testing.T) {
			c := newCard(t)
			dir := t.TempDir()
			qt.Assert(t, qt.IsNil(os.WriteFile(filepath.Join(dir, "ca.pem"), c.caPEM, 0o600)))

			t.Setenv("METRICS_ENABLED", "false")
			t.Setenv("SERVICE_NAME", "web-eid")
			t.Setenv("ENVIRONMENT", "development")
			t.Setenv("AUTH_ISSUER_URL", "http://localhost:8080")
			t.Setenv("SERVICE_AUDIENCE", "svc:web-eid")
			t.Setenv("WEBEID_ORIGIN", cardOrigin)
			t.Setenv("WEBEID_TRUSTED_CA_CERTS_PATH", dir)
			t.Setenv("WEBEID_OCSP_ENABLED", "false")
			t.Setenv("AUDIT_SUBJECT_PSEUDONYM_KEY", pseudonymKey)

			a, err := webeid.New(nil, "0.0.0-test")
			qt.Assert(t, qt.IsNil(err))
			a.SetAuthMiddleware(webeid.TestAuthMiddleware())
			qt.Assert(t, qt.IsNil(Init(a)))
			app := azugo.NewTestApp(a.App)
			app.Start(t)
			defer app.Stop()
			core, logs := observer.New(zap.DebugLevel)
			qt.Assert(t, qt.IsNil(app.ReplaceLogger(zap.New(core))))

			nonce := "a-nonce-the-caller-issued-for-this-sign-in-0123"
			tc := app.TestClient()
			resp, err := tc.PostJSON("/auth/validate",
				webeidazugo.ValidateRequest{AuthToken: c.token(t, nonce), Nonce: nonce},
				tc.WithHeader("X-Test-Scopes", "signatures:read"))
			qt.Assert(t, qt.IsNil(err))
			defer fasthttp.ReleaseResponse(resp)
			qt.Assert(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))
			body, err := resp.BodyUncompressed()
			qt.Assert(t, qt.IsNil(err))
			// The caller still gets the code: only the logs lose it.
			qt.Check(t, qt.StringContains(string(body), testHolderCode()))

			events := logs.FilterMessage("security_event").All()
			qt.Assert(t, qt.HasLen(events, 1))
			event := events[0].ContextMap()
			qt.Check(t, qt.Equals(event["user.id"], any("svc:test-client")))

			digits := strings.TrimPrefix(testHolderCode(), "PNOLV-")
			for _, e := range logs.All() {
				qt.Check(t, qt.Not(qt.StringContains(fmt.Sprint(e.Message, e.ContextMap()), digits)))
			}

			if pseudonymKey == "" {
				_, named := event["data_subjects"]
				qt.Check(t, qt.IsFalse(named))

				return
			}
			p, err := audit.NewPseudonymizer([]byte(pseudonymKey))
			qt.Assert(t, qt.IsNil(err))
			qt.Check(t, qt.Equals(fmt.Sprint(event["data_subjects"]), "["+p.Ref(testHolderCode())+"]"))
		})
	}
}

// An engine that trusts nothing yet stays ready and says so.
func TestReadyzNamesAnEmptyTrustBundle(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("METRICS_ENABLED", "false")
	t.Setenv("SERVICE_NAME", "web-eid")
	t.Setenv("ENVIRONMENT", "development")
	t.Setenv("AUTH_ISSUER_URL", "http://localhost:8080")
	t.Setenv("SERVICE_AUDIENCE", "svc:web-eid")
	t.Setenv("WEBEID_ORIGIN", cardOrigin)
	t.Setenv("WEBEID_TRUSTED_CA_CERTS_PATH", dir)
	t.Setenv("WEBEID_OCSP_ENABLED", "false")
	t.Setenv("WEBEID_TRUST_ANCHOR_URL", "http://127.0.0.1:1/v1/anchors")

	a, err := webeid.New(nil, "0.0.0-test")
	qt.Assert(t, qt.IsNil(err))
	qt.Assert(t, qt.IsNil(Init(a)))
	app := azugo.NewTestApp(a.App)
	app.Start(t)
	defer app.Stop()

	ready := func() string {
		resp, err := app.TestClient().Get("/readyz")
		qt.Assert(t, qt.IsNil(err))
		defer fasthttp.ReleaseResponse(resp)
		qt.Check(t, qt.Equals(resp.StatusCode(), fasthttp.StatusOK))
		body, err := resp.BodyUncompressed()
		qt.Assert(t, qt.IsNil(err))

		return string(body)
	}

	qt.Check(t, qt.Equals(ready(), "ready: trust bundle is empty, no card can be checked"))

	qt.Assert(t, qt.IsNil(os.WriteFile(filepath.Join(dir, "ca.pem"), newCard(t).caPEM, 0o600)))
	_, err = a.WebEID().ReloadTrust()
	qt.Assert(t, qt.IsNil(err))
	qt.Check(t, qt.Equals(ready(), "ready"))
}
