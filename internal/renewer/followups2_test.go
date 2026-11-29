package renewer

import (
	"bytes"
	"context"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/vettid/vettid-calls/internal/tlscert/certtest"
)

// forNameAlone: the server's name and nothing else, of any kind.
func TestForNameAlone(t *testing.T) {
	u, _ := url.Parse("https://turn.staging.vettid.org/")
	for what, c := range map[string]*x509.Certificate{
		"another name": {DNSNames: []string{name, "other.vettid.org"}},
		"no name":      {},
		"another only": {DNSNames: []string{"other.vettid.org"}},
		"an address":   {DNSNames: []string{name}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}},
		"an email":     {DNSNames: []string{name}, EmailAddresses: []string{"x@vettid.org"}},
		"a URI":        {DNSNames: []string{name}, URIs: []*url.URL{u}},
	} {
		if forNameAlone(c, name) {
			t.Errorf("%s: accepted", what)
		}
	}
	if !forNameAlone(&x509.Certificate{DNSNames: []string{name}}, name) {
		t.Fatal("the name alone was refused")
	}
}

// A foreign leaf held beside the renewer's own listed certificates: it
// is reported as unlisted, revoke and rekey revoke the listed ones, and
// never it.
func TestForeignLeafBesideOwn(t *testing.T) {
	for _, action := range []string{ActionRevoke, ActionRekey} {
		h, old, cur := issued2(t)
		foreign := h.ca.ca.Leaf(name, certtest.Opts{ExtraNames: []string{"other.vettid.org"}})
		h.sec.m["cert"] = foreign.Doc()
		res := h.run(t, Input{Action: action})
		if res.Unlisted != Serial(foreign.Cert) {
			t.Errorf("%s: unlisted %q", action, res.Unlisted)
		}
		// In the warning, and in the run's summary line (the one with the outcome).
		warned, summed := false, false
		for _, line := range strings.Split(h.logs.String(), "\n") {
			if !strings.Contains(line, "unlisted="+Serial(foreign.Cert)) {
				continue
			}
			warned = warned || strings.Contains(line, "level=WARN")
			summed = summed || strings.Contains(line, "outcome=")
		}
		if !warned || !summed {
			t.Errorf("%s: logged as a warning %v, in the summary %v", action, warned, summed)
		}
		got := map[string]bool{}
		for _, der := range h.ca.revoked {
			if bytes.Equal(der, foreign.Cert.Raw) {
				t.Errorf("%s: the foreign certificate was revoked", action)
			}
			c, _ := x509.ParseCertificate(der)
			got[Serial(c)] = true
		}
		if !got[Serial(old)] || !got[Serial(cur)] || len(h.ca.revoked) != 2 {
			t.Errorf("%s: revoked %v", action, got)
		}
		for _, c := range h.account(t).Issued {
			if c.Equal(foreign.Cert) {
				t.Errorf("%s: the foreign certificate was listed", action)
			}
		}
	}
	// The renewer's own held certificate, listed: nothing is reported.
	h, _, _ := issued2(t)
	if res := h.run(t, Input{Action: ActionRenew}); res.Unlisted != "" {
		t.Fatalf("%+v", res)
	}
}

// The profile message only for x/crypto's own refusal: not for a CA's
// problem that names a profile, not for a failure that does not.
func TestAdapterProfileGuards(t *testing.T) {
	m := newMiniCA(t)
	m.orderProblem = "urn:ietf:params:acme:error:invalidProfile"
	c := NewClient(m.srv.URL+"/dir", m.srv.Client(), Classic)(testKey(t), m.srv.URL+"/acct/1")
	_, err := c.Order(context.Background(), name)
	if err == nil || err.Error() != "the order failed: urn:ietf:params:acme:error:invalidProfile (Bad Request)" {
		t.Fatalf("a CA problem: %v", err)
	}
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	c = NewClient(gone.URL+"/dir", gone.Client(), Classic)(testKey(t), gone.URL+"/acct/1")
	_, err = c.Order(context.Background(), name)
	if err == nil || err.Error() != "the order failed: no answer from the CA" {
		t.Fatalf("no CA: %v", err)
	}
}
