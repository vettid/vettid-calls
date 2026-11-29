package renewer

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/vettid/vettid-calls/internal/tlscert/certtest"
)

// A pending key the CA says belongs to another account: the rollover
// fails, and nothing is promoted or rolled again.
func TestRolloverPendingKeyOfAnotherAccount(t *testing.T) {
	h := newHarness(t)
	h.run(t, Input{Action: ActionRegister})
	h.ca.failAt = "Rollover"
	if _, err := h.r.Run(context.Background(), Input{Action: ActionRollover}); err == nil {
		t.Fatal("no error")
	}
	h.ca.failAt = ""
	before := string(h.sec.m["acct"])
	pending := h.account(t).Pending
	// The CA now answers that the pending key is account 9's.
	h.ca.acctKey, h.ca.url = pending, "https://acme.test/acct/9"
	n := h.ca.rollovers
	res, err := h.r.Run(context.Background(), Input{Action: ActionRollover})
	if err == nil || res.Step != "rollover" || !strings.Contains(err.Error(), "another account") {
		t.Fatalf("%+v %v", res, err)
	}
	if h.ca.rollovers != n || string(h.sec.m["acct"]) != before {
		t.Fatal("rolled or stored despite another account's key")
	}
}

// A certificate in the secret that the renewer did not issue (another
// name beside the server's, or a chain its roots refuse) is not listed:
// revoke would reach for a certificate that is not this account's.
func TestForeignLeafIsNotListed(t *testing.T) {
	for what, put := range map[string]func(h *harness) []byte{
		"more names than the server's": func(h *harness) []byte {
			return h.ca.ca.Leaf(name, certtest.Opts{ExtraNames: []string{"other.vettid.org"}}).Doc()
		},
		"another CA's chain": func(*harness) []byte {
			return certtest.NewCA(time.Time{}, time.Time{}).Leaf(name, certtest.Opts{}).Doc()
		},
	} {
		h := newHarness(t)
		h.run(t, Input{Action: ActionRegister})
		h.sec.m["cert"] = put(h)
		puts := h.sec.puts["acct"]
		// revoke reads what is held and lists a missing leaf of ours first.
		if res := h.run(t, Input{Action: ActionRevoke}); res.Outcome != OutcomeKept {
			t.Errorf("%s: %+v", what, res)
		}
		if a := h.account(t); len(a.Issued) != 0 || h.sec.puts["acct"] != puts {
			t.Errorf("%s: listed (%d)", what, len(a.Issued))
		}
	}
}

// The adapter names a profile the CA's directory does not list.
func TestAdapterUnlistedProfile(t *testing.T) {
	m := newMiniCA(t)
	c := NewClient(m.srv.URL+"/dir", m.srv.Client(), "shortlived")(testKey(t), m.srv.URL+"/acct/1")
	_, err := c.Order(context.Background(), name)
	if err == nil || err.Error() != "the order failed: the CA does not offer the issuance profile shortlived" {
		t.Fatalf("%v", err)
	}
	m.mu.Lock()
	_, ordered := m.payloads["/order"]
	m.mu.Unlock()
	if ordered {
		t.Fatal("an order was sent")
	}
}
