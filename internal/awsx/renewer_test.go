package awsx

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
)

// r53Stub answers Route 53 calls with handler and keeps each request's
// method, path and body.
type r53Stub struct {
	mu   sync.Mutex
	reqs []string
}

func (s *r53Stub) client(t *testing.T, handler func(method, path string) (int, string)) *route53.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.reqs = append(s.reqs, r.Method+" "+r.URL.Path+" "+string(b))
		s.mu.Unlock()
		code, body := handler(r.Method, r.URL.Path)
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return route53.New(route53.Options{Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), RetryMaxAttempts: 1,
		Credentials: credentials.NewStaticCredentialsProvider("AKIDEXAMPLE", "test", "")})
}

const (
	r53NS      = `xmlns="https://route53.amazonaws.com/doc/2013-04-01/"`
	changeXML  = `<?xml version="1.0"?><ChangeResourceRecordSetsResponse ` + r53NS + `><ChangeInfo><Id>/change/C1</Id><Status>PENDING</Status><SubmittedAt>2026-11-29T00:00:00Z</SubmittedAt></ChangeInfo></ChangeResourceRecordSetsResponse>`
	insyncXML  = `<?xml version="1.0"?><GetChangeResponse ` + r53NS + `><ChangeInfo><Id>/change/C1</Id><Status>INSYNC</Status><SubmittedAt>2026-11-29T00:00:00Z</SubmittedAt></ChangeInfo></GetChangeResponse>`
	deniedXML  = `<?xml version="1.0"?><ErrorResponse ` + r53NS + `><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>User: arn:aws:sts::1:assumed-role/x is not authorized</Message></Error><RequestId>r</RequestId></ErrorResponse>`
	missingXML = `<?xml version="1.0"?><InvalidChangeBatch ` + r53NS + `><Messages><Message>Tried to delete resource record set [name='_acme-challenge.turn.staging.vettid.org.', type='TXT'] but it was not found</Message></Messages><RequestId>r</RequestId></InvalidChangeBatch>`
)

// Upsert writes one TXT record, quoted, with a short TTL, in the one
// zone; Delete deletes that record; WaitInSync waits for INSYNC.
func TestRoute53TXT(t *testing.T) {
	s := &r53Stub{}
	c := s.client(t, func(m, p string) (int, string) {
		if m == http.MethodGet {
			return 200, insyncXML
		}
		return 200, changeXML
	})
	r := &Route53TXT{Client: c, ZoneID: "Z0123456789ABCDEFGHIJ", Poll: time.Millisecond}
	name := "_acme-challenge.turn.staging.vettid.org"
	change, err := r.Upsert(context.Background(), name, "rec-value")
	if err != nil || change != "/change/C1" {
		t.Fatalf("%q %v", change, err)
	}
	if err := r.WaitInSync(context.Background(), change); err != nil {
		t.Fatal(err)
	}
	if err := r.Delete(context.Background(), name, "rec-value"); err != nil {
		t.Fatal(err)
	}
	if len(s.reqs) != 3 {
		t.Fatalf("%d requests", len(s.reqs))
	}
	for i, action := range map[int]string{0: "UPSERT", 2: "DELETE"} {
		q := s.reqs[i]
		for _, want := range []string{"POST /2013-04-01/hostedzone/Z0123456789ABCDEFGHIJ/rrset", "<Action>" + action + "</Action>",
			"<Name>" + name + "</Name>", "<Type>TXT</Type>", "<TTL>60</TTL>", "<Value>&#34;rec-value&#34;</Value>"} {
			if !strings.Contains(q, want) {
				t.Errorf("%s: %q not in %s", action, want, q)
			}
		}
	}
	if !strings.HasPrefix(s.reqs[1], "GET /2013-04-01/change/C1") {
		t.Errorf("GetChange: %s", s.reqs[1])
	}
}

// A GetChange that fails is the error, at once, by its code only; a
// delete of a record that is not there is not one.
func TestRoute53TXTErrors(t *testing.T) {
	s := &r53Stub{}
	c := s.client(t, func(m, p string) (int, string) {
		if m == http.MethodGet {
			return 403, deniedXML
		}
		return 400, missingXML
	})
	r := &Route53TXT{Client: c, ZoneID: "Z1", Poll: time.Hour}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err := r.WaitInSync(ctx, "/change/C1")
	if err == nil || !strings.Contains(err.Error(), "AccessDenied") || strings.Contains(err.Error(), "arn:aws") || ctx.Err() != nil {
		t.Fatalf("%v (ctx %v)", err, ctx.Err())
	}
	if err := r.Delete(context.Background(), "_acme-challenge.turn.staging.vettid.org", "v"); err != nil {
		t.Fatalf("a missing record: %v", err)
	}
	// Any other failure of the delete is one.
	c2 := (&r53Stub{}).client(t, func(string, string) (int, string) { return 403, deniedXML })
	if err := (&Route53TXT{Client: c2, ZoneID: "Z1"}).Delete(context.Background(), "n", "v"); err == nil {
		t.Fatal("a refused delete passed")
	}
}

// Put: a new version of the named secret; an empty or oversized value is
// not sent; a missing secret says the operator creates it.
func TestSecretsPut(t *testing.T) {
	var got []map[string]any
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var v map[string]any
		_ = json.NewDecoder(r.Body).Decode(&v)
		v["target"] = r.Header.Get("X-Amz-Target")
		got = append(got, v)
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.WriteHeader(status)
		if status != 200 {
			_, _ = io.WriteString(w, `{"__type":"ResourceNotFoundException","message":"no"}`)
			return
		}
		_, _ = io.WriteString(w, `{"Name":"x","VersionId":"v"}`)
	}))
	defer srv.Close()
	s := &Secrets{Client: secretsmanager.New(secretsmanager.Options{Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), RetryMaxAttempts: 1,
		Credentials: credentials.NewStaticCredentialsProvider("AKIDEXAMPLE", "test", "")}), MaxSize: 10}
	if err := s.Put(context.Background(), "vettid-org/staging/calls/tls-cert", []byte(`{"a":1}`)); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0]["target"] != "secretsmanager.PutSecretValue" || got[0]["SecretId"] != "vettid-org/staging/calls/tls-cert" || got[0]["SecretString"] != `{"a":1}` {
		t.Fatalf("%v", got)
	}
	for _, v := range [][]byte{nil, []byte("01234567890")} {
		if err := s.Put(context.Background(), "x", v); err == nil {
			t.Errorf("%d bytes sent", len(v))
		}
	}
	if len(got) != 1 {
		t.Fatal("an invalid value was sent")
	}
	status = 400
	if err := s.Put(context.Background(), "x", []byte("{}")); err == nil || !strings.Contains(err.Error(), "operator creates it") {
		t.Fatalf("%v", err)
	}
}
