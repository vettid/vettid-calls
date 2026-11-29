package renewer

import (
	"bytes"
	"context"
	"crypto/x509"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-calls/internal/metrics"
	"github.com/vettid/vettid-calls/internal/tlscert/certtest"
)

// issued2 registers and issues twice: two listed certificates, the
// second current.
func issued2(t *testing.T) (*harness, *x509.Certificate, *x509.Certificate) {
	t.Helper()
	h := newHarness(t)
	h.run(t, Input{Action: ActionRegister})
	h.run(t, Input{Action: ActionRenew})
	old := h.cert(t).Leaf()
	h.run(t, Input{Action: ActionForce})
	return h, old, h.cert(t).Leaf()
}

// A certificate secret that cannot be read fails every action that
// depends on it at cert_read, before anything is issued or revoked: a
// read error is never "nothing held".
func TestCertReadFailsClosed(t *testing.T) {
	for _, in := range []Input{
		{Action: ActionRenew}, {Action: ActionForce}, {Action: ActionRekey}, {Action: ActionRevoke},
	} {
		h, old, cur := issued2(t)
		orders, puts := h.ca.orders, h.sec.puts["cert"]
		h.sec.getFail = func(id string) bool { return id == "cert" }
		h.r.Metrics.Take() // what the earlier runs set
		res, err := h.r.Run(context.Background(), in)
		if err == nil || res.Step != "cert_read" || res.Outcome != OutcomeFailed {
			t.Errorf("%s: %+v %v", in.Action, res, err)
		}
		if len(h.ca.revoked) != 0 || h.ca.orders != orders || h.sec.puts["cert"] != puts {
			t.Errorf("%s: revoked %d, orders %d→%d, cert puts %d→%d", in.Action, len(h.ca.revoked), orders, h.ca.orders, puts, h.sec.puts["cert"])
		}
		// No tls_life_left from a read that failed (not a false 0), and
		// renew{failed} is put.
		_, data := h.r.Metrics.Take()
		failed := false
		for _, d := range data {
			if d.Name == "tls_life_left" {
				t.Errorf("%s: tls_life_left put after a failed read", in.Action)
			}
			failed = failed || d.Name == "renew"
		}
		if !failed {
			t.Errorf("%s: no renew metric", in.Action)
		}
		if !strings.Contains(h.logs.String(), "step=cert_read") {
			t.Errorf("%s: the failed read is not logged", in.Action)
		}
		// The current one with serials, without "current": still refused
		// at the read, not let through.
		res, err = h.r.Run(context.Background(), Input{Action: ActionRevoke, Serials: []string{Serial(cur), Serial(old)}})
		if err == nil || res.Step != "cert_read" || len(h.ca.revoked) != 0 {
			t.Errorf("serials: %+v %v", res, err)
		}
	}
}

// rekey revokes the older certificates and never the one it just issued,
// even when the secret cannot be read back after the put.
func TestRekeyCurrentIsTheIssuedOne(t *testing.T) {
	h, old, prev := issued2(t)
	putsBefore := h.sec.puts["cert"]
	h.sec.getFail = func(id string) bool { return id == "cert" && h.sec.puts["cert"] > putsBefore }
	res := h.run(t, Input{Action: ActionRekey})
	h.sec.getFail = nil
	cur := h.cert(t).Leaf()
	if cur.Equal(prev) || cur.Equal(old) {
		t.Fatal("not replaced")
	}
	if len(h.ca.revoked) != 2 {
		t.Fatalf("revoked %d: %+v", len(h.ca.revoked), res)
	}
	for _, der := range h.ca.revoked {
		if bytes.Equal(der, cur.Raw) {
			t.Fatal("rekey revoked its own new certificate")
		}
	}
	if a := h.account(t); len(a.Issued) != 1 || !a.Issued[0].Equal(cur) {
		t.Fatal("the new certificate is not the one listed")
	}
}

// A held certificate that parses but does not verify for the renewer (a
// chain its roots refuse, say) is still the one the server may serve: a
// revoke without serials leaves it, renew replaces it.
func TestInvalidStoredCertificate(t *testing.T) {
	h, old, cur := issued2(t)
	h.r.Roots = certtest.NewCA(time.Time{}, time.Time{}).Roots() // the renewer no longer accepts the chain
	res := h.run(t, Input{Action: ActionRevoke})
	if len(res.Revoked) != 1 || res.Revoked[0] != Serial(old) {
		t.Fatalf("%+v", res)
	}
	for _, der := range h.ca.revoked {
		if bytes.Equal(der, cur.Raw) {
			t.Fatal("the held certificate was revoked")
		}
	}
	// renew: what is held is not valid, so it issues (and the new chain
	// fails the renewer's own check: nothing is put).
	if res, err := h.r.Run(context.Background(), Input{Action: ActionRenew}); err == nil || res.Step != "verify" || !h.cert(t).Leaf().Equal(cur) {
		t.Fatalf("%+v %v", res, err)
	}
	// A document that does not parse: renew issues.
	h.r.Roots = h.ca.ca.Roots()
	h.sec.m["cert"] = []byte(`{"key":"x","chain":"y"}`)
	if res := h.run(t, Input{Action: ActionRenew}); res.Outcome != OutcomeIssued {
		t.Fatalf("%+v", res)
	}
	if v := h.r.Metrics.Value("tls_life_left"); v < 98 {
		t.Fatal("tls_life_left", v)
	}
}

// A certificate put whose account put failed is listed by the next run,
// so revoke can reach it.
func TestUnlistedCertificateIsListed(t *testing.T) {
	h := newHarness(t)
	h.run(t, Input{Action: ActionRegister})
	h.sec.fail = "acct"
	if res, err := h.r.Run(context.Background(), Input{Action: ActionRenew}); err == nil || res.Step != "account_put" || res.Outcome != OutcomeFailed {
		t.Fatalf("%+v %v", res, err)
	}
	leaf := h.cert(t).Leaf()
	if len(h.account(t).Issued) != 0 {
		t.Fatal("listed despite the failed put")
	}
	h.sec.fail = ""
	if res := h.run(t, Input{Action: ActionRenew}); res.Outcome != OutcomeKept {
		t.Fatalf("%+v", res)
	}
	if a := h.account(t); len(a.Issued) != 1 || !a.Issued[0].Equal(leaf) {
		t.Fatal("not listed by the next run")
	}
	// And revoke reaches it when asked.
	res := h.run(t, Input{Action: ActionRevoke, Serials: []string{Serial(leaf)}, Current: true})
	if len(res.Revoked) != 1 {
		t.Fatalf("%+v", res)
	}
}

// rollover stores the new key as pending before asking the CA, so no
// failure loses the account.
func TestRolloverPending(t *testing.T) {
	t.Run("the CA refuses: tried again with the pending key", func(t *testing.T) {
		h := newHarness(t)
		h.run(t, Input{Action: ActionRegister})
		old := h.account(t).Key
		h.ca.failAt = "Rollover"
		if res, err := h.r.Run(context.Background(), Input{Action: ActionRollover}); err == nil || res.Step != "rollover" {
			t.Fatalf("%+v %v", res, err)
		}
		a := h.account(t)
		if a.Pending == nil || !sameKey(a.Key, old) || !sameKey(h.ca.acctKey, old) {
			t.Fatal("the pending key is not stored, or the key changed")
		}
		pending := a.Pending
		// Nothing else runs while a rollover is pending.
		if res, err := h.r.Run(context.Background(), Input{Action: ActionRenew}); err == nil || res.Step != "account" || h.ca.orders != 0 {
			t.Fatalf("%+v %v", res, err)
		}
		h.ca.failAt = ""
		h.run(t, Input{Action: ActionRollover})
		a = h.account(t)
		if a.Pending != nil || !sameKey(a.Key, pending) || !sameKey(h.ca.acctKey, pending) {
			t.Fatal("not promoted")
		}
		h.run(t, Input{Action: ActionRenew})
	})
	t.Run("the CA switched but the answer was lost: promoted, not rolled again", func(t *testing.T) {
		h := newHarness(t)
		h.run(t, Input{Action: ActionRegister})
		h.ca.failAt = "RolloverLost"
		if _, err := h.r.Run(context.Background(), Input{Action: ActionRollover}); err == nil {
			t.Fatal("no error")
		}
		pending := h.account(t).Pending
		if !sameKey(h.ca.acctKey, pending) {
			t.Fatal("the fake did not switch")
		}
		h.ca.failAt = ""
		n := h.ca.rollovers
		h.run(t, Input{Action: ActionRollover})
		a := h.account(t)
		if h.ca.rollovers != n || a.Pending != nil || !sameKey(a.Key, pending) {
			t.Fatal("not promoted from the CA's answer")
		}
		h.run(t, Input{Action: ActionForce})
	})
	t.Run("the pending put fails: the CA is not asked", func(t *testing.T) {
		h := newHarness(t)
		h.run(t, Input{Action: ActionRegister})
		old := h.ca.acctKey
		h.sec.fail = "acct"
		if res, err := h.r.Run(context.Background(), Input{Action: ActionRollover}); err == nil || res.Step != "account_put" {
			t.Fatalf("%+v %v", res, err)
		}
		if h.ca.rollovers != 0 || !sameKey(h.ca.acctKey, old) {
			t.Fatal("the CA was asked")
		}
	})
	t.Run("the CA cannot say which key it holds: nothing changes", func(t *testing.T) {
		h := newHarness(t)
		h.run(t, Input{Action: ActionRegister})
		h.ca.failAt = "Rollover"
		h.r.Run(context.Background(), Input{Action: ActionRollover})
		before := string(h.sec.m["acct"])
		h.ca.failAt = "KeyAccount"
		n := h.ca.rollovers
		if res, err := h.r.Run(context.Background(), Input{Action: ActionRollover}); err == nil || res.Step != "rollover" || h.ca.rollovers != n || string(h.sec.m["acct"]) != before {
			t.Fatalf("%+v %v", res, err)
		}
	})
}

// Every issuance has a key of its own, not the account's and not the
// previous one's.
func TestFreshKeyPerIssuance(t *testing.T) {
	h, _, _ := issued2(t)
	h.run(t, Input{Action: ActionRekey})
	if len(h.ca.csrKeys) != 3 {
		t.Fatal(len(h.ca.csrKeys))
	}
	acct := h.account(t).Key.Public()
	for i, k := range h.ca.csrKeys {
		if k.(pubKey).Equal(acct) {
			t.Fatal("an issuance used the account key")
		}
		for _, j := range h.ca.csrKeys[:i] {
			if k.(pubKey).Equal(j) {
				t.Fatal("a key was used twice")
			}
		}
	}
	if !h.ca.csrKeys[2].(pubKey).Equal(h.cert(t).Key.Public()) {
		t.Fatal("the stored key is not the last issuance's")
	}
}

// The run's deadline stops a wait, and the TXT record is still deleted,
// with a context of its own.
func TestDeadlineDeletesTheRecord(t *testing.T) {
	h := newHarness(t)
	h.run(t, Input{Action: ActionRegister})
	h.ca.block = true
	h.r.RunLimit = 100 * time.Millisecond
	start := time.Now()
	res, err := h.r.Run(context.Background(), Input{Action: ActionRenew})
	if err == nil || res.Step != "challenge" || time.Since(start) > 5*time.Second {
		t.Fatalf("%+v %v", res, err)
	}
	if h.dns.deletes != 1 || len(h.dns.records) != 0 || h.dns.deleteCtxErr != nil {
		t.Fatalf("deletes %d records %v ctx %v", h.dns.deletes, h.dns.records, h.dns.deleteCtxErr)
	}
	if h.r.Metrics.Value("renew", metrics.Dim{Name: "outcome", Value: OutcomeFailed}) != 1 {
		t.Fatal("renew{failed}")
	}
}

// A leaf with another name or an address beside the server's is not put.
func TestLeafForTheNameAlone(t *testing.T) {
	for what, o := range map[string]certtest.Opts{
		"another name": {ExtraNames: []string{"other.vettid.org"}},
		"an address":   {IPs: []net.IP{net.ParseIP("192.0.2.1")}},
	} {
		h := newHarness(t)
		h.run(t, Input{Action: ActionRegister})
		h.ca.extra = o
		if res, err := h.r.Run(context.Background(), Input{Action: ActionRenew}); err == nil || res.Step != "verify" || string(h.sec.m["cert"]) != `{}` {
			t.Errorf("%s: %+v %v", what, res, err)
		}
	}
}
