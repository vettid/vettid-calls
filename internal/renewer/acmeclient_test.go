package renewer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/acme"

	"github.com/vettid/vettid-calls/internal/tlscert/certtest"
)

// miniCA is just enough of an RFC 8555 server to see what the adapter
// sends: the directory, nonces, and a record of each POST's payload.
type miniCA struct {
	srv      *httptest.Server
	mu       sync.Mutex
	payloads map[string][]byte // path → last payload
	// account answers newAccount with onlyReturnExisting: "" is
	// accountDoesNotExist.
	account string
	// orderProblem is the problem type newOrder answers (default
	// rejectedIdentifier).
	orderProblem string
}

func newMiniCA(t *testing.T) *miniCA {
	t.Helper()
	m := &miniCA{payloads: map[string][]byte{}}
	mux := http.NewServeMux()
	nonce := func(w http.ResponseWriter) { w.Header().Set("Replay-Nonce", "n"+time.Now().Format("150405.000000000")) }
	mux.HandleFunc("/dir", func(w http.ResponseWriter, r *http.Request) {
		b := m.srv.URL
		json.NewEncoder(w).Encode(map[string]any{"newNonce": b + "/nonce", "newAccount": b + "/acct", "newOrder": b + "/order",
			"revokeCert": b + "/revoke", "keyChange": b + "/kc", "meta": map[string]any{"profiles": map[string]string{"classic": "90 days"}}})
	})
	mux.HandleFunc("/nonce", func(w http.ResponseWriter, r *http.Request) { nonce(w) })
	problem := func(w http.ResponseWriter, typ string, code int) {
		nonce(w)
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(map[string]any{"type": typ, "detail": "test"})
	}
	record := func(r *http.Request) []byte {
		var jws struct{ Payload string }
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &jws)
		p, _ := base64.RawURLEncoding.DecodeString(jws.Payload)
		m.mu.Lock()
		m.payloads[r.URL.Path] = p
		m.mu.Unlock()
		return p
	}
	mux.HandleFunc("/acct", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		if m.account == "" {
			problem(w, "urn:ietf:params:acme:error:accountDoesNotExist", 400)
			return
		}
		nonce(w)
		w.Header().Set("Location", m.account)
		json.NewEncoder(w).Encode(map[string]any{"status": "valid"})
	})
	mux.HandleFunc("/order", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		typ := m.orderProblem
		if typ == "" {
			typ = "urn:ietf:params:acme:error:rejectedIdentifier"
		}
		problem(w, typ, 400)
	})
	mux.HandleFunc("/revoke", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		nonce(w)
	})
	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *miniCA) payload(t *testing.T, path string) map[string]any {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	var v map[string]any
	if err := json.Unmarshal(m.payloads[path], &v); err != nil {
		t.Fatalf("%s: %v (%q)", path, err, m.payloads[path])
	}
	return v
}

func testKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The revoke reason is keyCompromise (1), signed with the account key.
func TestAdapterRevokeReason(t *testing.T) {
	m := newMiniCA(t)
	c := NewClient(m.srv.URL+"/dir", m.srv.Client(), Classic)(testKey(t), m.srv.URL+"/acct/1")
	leaf := certtest.NewCA(time.Time{}, time.Time{}).Leaf(name, certtest.Opts{})
	if err := c.Revoke(context.Background(), leaf.Cert.Raw); err != nil {
		t.Fatal(err)
	}
	p := m.payload(t, "/revoke")
	if p["reason"] != float64(1) || acme.CRLReasonKeyCompromise != 1 { // RFC 5280 keyCompromise
		t.Fatalf("reason %v", p["reason"])
	}
	if p["certificate"] != base64.RawURLEncoding.EncodeToString(leaf.Cert.Raw) {
		t.Fatal("another certificate")
	}
}

// Orders ask for the configured profile; an empty one asks for none.
func TestAdapterOrderProfile(t *testing.T) {
	m := newMiniCA(t)
	for profile, want := range map[string]any{Classic: "classic", "": nil} {
		c := NewClient(m.srv.URL+"/dir", m.srv.Client(), profile)(testKey(t), m.srv.URL+"/acct/1")
		_, err := c.Order(context.Background(), name)
		if err == nil || !strings.Contains(err.Error(), "rejectedIdentifier") {
			t.Fatalf("%q: %v", profile, err)
		}
		if got := m.payload(t, "/order")["profile"]; got != want {
			t.Errorf("%q: profile %v", profile, got)
		}
	}
	// A profile the CA does not list is refused before any order.
	c := NewClient(m.srv.URL+"/dir", m.srv.Client(), "shortlived")(testKey(t), m.srv.URL+"/acct/1")
	if _, err := c.Order(context.Background(), name); err == nil {
		t.Fatal("an unlisted profile was ordered")
	}
}

// KeyAccount: the key's account, or ErrNoAccount.
func TestAdapterKeyAccount(t *testing.T) {
	m := newMiniCA(t)
	c := NewClient(m.srv.URL+"/dir", m.srv.Client(), Classic)(testKey(t), "")
	if _, err := c.KeyAccount(context.Background()); !errors.Is(err, ErrNoAccount) {
		t.Fatalf("%v", err)
	}
	if m.payload(t, "/acct")["onlyReturnExisting"] != true {
		t.Fatal("not onlyReturnExisting: it could register")
	}
	m.account = m.srv.URL + "/acct/7"
	if u, err := c.KeyAccount(context.Background()); err != nil || u != m.account {
		t.Fatalf("%q %v", u, err)
	}
}

// problem names the CA's problems inside an authorization's or an order's
// error, and nothing of a request.
func TestProblem(t *testing.T) {
	dns := &acme.Error{ProblemType: "urn:ietf:params:acme:error:dns", StatusCode: 400, Detail: "SECRET-DETAIL"}
	for err, want := range map[error]string{
		&acme.AuthorizationError{URI: "https://ca/authz/SECRET", Errors: []error{dns}}: "the authorization is invalid: urn:ietf:params:acme:error:dns (Bad Request)",
		&acme.AuthorizationError{}: "the authorization is invalid",
		&acme.OrderError{OrderURL: "https://ca/order/SECRET", Status: "invalid", Problem: dns}: "the order is invalid: urn:ietf:params:acme:error:dns (Bad Request)",
		&acme.OrderError{Status: "invalid"}:                                                    "the order is invalid",
		context.DeadlineExceeded:                                                               "the run's deadline passed",
		errors.New("SECRET"):                                                                   "no answer from the CA",
	} {
		if got := problem(err); got != want || strings.Contains(got, "SECRET") {
			t.Errorf("%T: %q", err, got)
		}
	}
}
