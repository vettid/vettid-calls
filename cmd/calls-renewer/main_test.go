package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-lambda-go/lambda"

	"github.com/vettid/vettid-calls/internal/metrics"
	"github.com/vettid/vettid-calls/internal/renewer"
)

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func base() map[string]string {
	return map[string]string{"CALLS_TURN_HOST": "turn.staging.vettid.org", "CALLS_TLS_SECRET_ID": "vettid-org/staging/calls/tls-cert",
		"CALLS_ACME_ACCOUNT_SECRET_ID": "vettid-org/staging/calls/acme-account", "CALLS_ZONE_ID": "Z0123456789ABCDEFGHIJ",
		"AWS_REGION": "us-east-1"}
}

func TestLoad(t *testing.T) {
	c, err := load(env(base()))
	if err != nil || c.directory != renewer.LetsEncrypt || c.pinned != "" || c.namespace != "vettid-calls" || c.profile != renewer.Classic {
		t.Fatalf("%v %+v", err, c)
	}
	// "none" asks for the CA's default profile (a CA without profiles).
	m := base()
	m["CALLS_ACME_PROFILE"] = "none"
	if c, err := load(env(m)); err != nil || c.profile != "" {
		t.Fatalf("%v %+v", err, c)
	}
	for name, mut := range map[string]func(map[string]string){
		"no host":        func(m map[string]string) { delete(m, "CALLS_TURN_HOST") },
		"no cert secret": func(m map[string]string) { delete(m, "CALLS_TLS_SECRET_ID") },
		"same secrets":   func(m map[string]string) { m["CALLS_ACME_ACCOUNT_SECRET_ID"] = m["CALLS_TLS_SECRET_ID"] },
		"http directory": func(m map[string]string) { m["CALLS_ACME_DIRECTORY"] = "http://acme.test/dir" },
		"http pinned":    func(m map[string]string) { m["CALLS_ACME_ACCOUNT"] = "http://acme.test/acct/1" },
		"bad zone":       func(m map[string]string) { m["CALLS_ZONE_ID"] = "/hostedzone/Z1" },
		"no region":      func(m map[string]string) { delete(m, "AWS_REGION") },
		"bad namespace":  func(m map[string]string) { m["CALLS_METRICS_NAMESPACE"] = "a b" },
		"bad profile":    func(m map[string]string) { m["CALLS_ACME_PROFILE"] = "Classic 90" },
	} {
		m := base()
		mut(m)
		if _, err := load(env(m)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// The handler: an input that fails returns an error naming the step
// only, and the metrics are put either way.
func TestHandler(t *testing.T) {
	rec := &metrics.Recorder{}
	reg := metrics.New("test", nil)
	r := &renewer.Renewer{Name: "turn.staging.vettid.org", CertSecret: "c", AccountSecret: "a", Metrics: reg, Secrets: nilSecrets{}}
	h := handler(r, reg, rec, nil)
	res, err := h(context.Background(), renewer.Input{Action: "delete"})
	if err == nil || err.Error() != "delete failed at input" || res.Step != "input" {
		t.Fatalf("%+v %v", res, err)
	}
	if len(rec.Data) != 1 {
		t.Fatal("metrics not put")
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), "PRIVATE") {
		t.Fatal(string(b))
	}
}

// The function's input is strict: a field it does not know fails the
// invocation before anything runs, so "serial" for "serials" cannot mean
// "every listed certificate".
func TestStrictInput(t *testing.T) {
	reg := metrics.New("test", nil)
	ran := 0
	sec := countingSecrets{n: &ran}
	r := &renewer.Renewer{Name: "turn.staging.vettid.org", CertSecret: "c", AccountSecret: "a", Metrics: reg, Secrets: sec}
	h := lambda.NewHandlerWithOptions(handler(r, reg, &metrics.Recorder{}, nil), lambdaOptions...)
	for _, in := range []string{`{"action":"revoke","serial":["01"]}`, `{"action":"revoke","Serials":["01"],"current":true,"x":1}`} {
		if _, err := h.Invoke(context.Background(), []byte(in)); err == nil {
			t.Errorf("accepted %s", in)
		}
	}
	if ran != 0 {
		t.Fatal("the renewer ran on a refused input")
	}
	if _, err := h.Invoke(context.Background(), []byte(`{"action":"delete"}`)); err == nil || ran == 0 {
		t.Fatal("a known field did not reach the renewer")
	}
}

// The metrics put after a run is bounded: a sink that hangs does not hold
// the invocation past flushTimeout.
func TestFlushTimeout(t *testing.T) {
	defer func(d time.Duration) { flushTimeout = d }(flushTimeout)
	flushTimeout = 50 * time.Millisecond
	reg := metrics.New("test", nil)
	r := &renewer.Renewer{Name: "turn.staging.vettid.org", CertSecret: "c", AccountSecret: "a", Metrics: reg, Secrets: nilSecrets{}}
	sink := &hangingSink{}
	start := time.Now()
	if _, err := handler(r, reg, sink, slog.New(slog.DiscardHandler))(context.Background(), renewer.Input{Action: "delete"}); err == nil {
		t.Fatal("no error")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the handler took %v", d)
	}
	if !sink.hadDeadline || !sink.ended {
		t.Fatalf("%+v", sink)
	}
}

type hangingSink struct{ hadDeadline, ended bool }

func (s *hangingSink) Put(ctx context.Context, _ string, _ time.Time, _ []metrics.Datum) error {
	_, s.hadDeadline = ctx.Deadline()
	<-ctx.Done()
	s.ended = true
	return ctx.Err()
}

type countingSecrets struct{ n *int }

func (c countingSecrets) Get(context.Context, string) ([]byte, error) {
	*c.n++
	return []byte(`{}`), nil
}
func (countingSecrets) Put(context.Context, string, []byte) error { return nil }

type nilSecrets struct{}

func (nilSecrets) Get(context.Context, string) ([]byte, error) { return []byte(`{}`), nil }
func (nilSecrets) Put(context.Context, string, []byte) error   { return nil }
