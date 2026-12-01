package turnagent

import (
	"bufio"
	"errors"
	"io"
	"math"
	"strconv"
	"strings"
	"sync"
)

// Prometheus metric names of coturn 4.18.0 (src/apps/relay/prom_server.c).
// turn-agent reads them on the loopback interface. coturn is never given
// prometheus-username-labels, so no series carries a username; the only
// labels are realm, type and cause.
const (
	promAllocations  = "turn_total_allocations"        // gauge, by type
	promAuthFailures = "turn_auth_credential_failures" // counter, by cause
	promSTUN         = "stun_binding_request"          // counter
	promSentClient   = "turn_total_traffic_sentb"      // counter: bytes sent to clients, finished sessions
	promSentPeer     = "turn_total_traffic_peer_sentb" // counter: bytes sent to peers, finished sessions
)

// Scrape is the values turn-agent takes from one Prometheus exposition.
type Scrape struct {
	Allocations  float64
	AuthFailures float64
	STUNBindings float64
	BytesSent    float64
}

// ErrExposition is a scrape that does not parse, or has no series named
// as coturn names them (turn_ or stun_).
var ErrExposition = errors.New("turnagent: not a coturn exposition")

// ParseExposition reads the Prometheus text format and sums the series
// turn-agent uses. Lines it does not need are skipped; their labels are
// never kept. coturn leaves a series out until its first event since it
// started: after a fresh start with no traffic it has only
// turn_ratelimit_occupied_buckets and turn_ratelimit_total_buckets, with
// no stun_binding_* and no turn_total_*. So an exposition is coturn's
// when it has any series whose name starts with turn_ or stun_, and a
// series the agent reads that is missing counts as 0.
func ParseExposition(r io.Reader) (Scrape, error) {
	var s Scrape
	seen := false
	sc := bufio.NewScanner(io.LimitReader(r, 4<<20))
	sc.Buffer(make([]byte, 64<<10), 64<<10)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		name := line
		if i := strings.IndexAny(line, "{ \t"); i >= 0 {
			name = line[:i]
		}
		if strings.HasPrefix(name, "turn_") || strings.HasPrefix(name, "stun_") {
			seen = true
		}
		var dst *float64
		switch name {
		case promAllocations:
			dst = &s.Allocations
		case promAuthFailures:
			dst = &s.AuthFailures
		case promSTUN:
			dst = &s.STUNBindings
		case promSentClient, promSentPeer:
			dst = &s.BytesSent
		default:
			continue
		}
		// The value follows the labels: "name{...} value [timestamp]".
		rest := line[len(name):]
		if strings.HasPrefix(rest, "{") {
			j := strings.LastIndexByte(rest, '}')
			if j < 0 {
				return Scrape{}, ErrExposition
			}
			rest = rest[j+1:]
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			return Scrape{}, ErrExposition
		}
		v, err := strconv.ParseFloat(f[0], 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return Scrape{}, ErrExposition
		}
		*dst += v
	}
	if err := sc.Err(); err != nil {
		return Scrape{}, ErrExposition
	}
	if !seen {
		return Scrape{}, ErrExposition
	}
	return s, nil
}

// delta is a counter's growth since prev; a counter that went down was
// reset (coturn restarted), and then all of cur is new.
func delta(prev, cur float64) float64 {
	if cur < prev {
		return cur
	}
	return cur - prev
}

// Refusal reasons: the closed set of allocations_refused{reason} (§10).
const (
	RefusedQuotaUser  = "quota_user"
	RefusedQuotaTotal = "quota_total"
	RefusedCapacity   = "capacity"
)

// LogCounter counts allocation refusals in coturn's log, which coturn
// 4.18.0 does not expose as Prometheus counters. It reads coturn's
// standard output through a pipe, matches each line against fixed
// strings, adds to a counter and drops the line: no line is stored,
// written or forwarded (§10: coturn's log is discarded on the instance).
type LogCounter struct {
	// TotalQuota and Allocations tell a total-quota refusal from a
	// per-credential one: coturn answers both "486 Allocation Quota
	// Reached" (userdb.c check_new_allocation_quota).
	TotalQuota  int
	Allocations func() float64

	mu      sync.Mutex
	refused map[string]float64
}

// The log texts of coturn 4.18.0 (ns_turn_server.c log_method and
// ns_turn_msg.c get_default_reason). log_method writes an ALLOCATE
// answer only in verbose mode, as "... incoming packet ALLOCATE
// processed, error <code>: <reason> (session <id>)".
const (
	logAllocateError = "incoming packet ALLOCATE processed, error "
	logQuota         = "486: Allocation Quota Reached "
	logBandwidth     = "486: Allocation Bandwidth Quota Reached "
)

// logNoRelayPort are the 508 answers to an ALLOCATE that mean the server
// had no relay socket left (ns_turn_server.c create_relay_connection;
// "Insufficient Capacity" is the default text when no reason was set).
// Other 508 answers are about the request, not the server's capacity,
// and are not counted: "Dual allocation cannot be supported in the
// current server configuration" (a client asking for IPv4 and IPv6 at
// once while external-ip is set) and "Cannot find reserved socket" (an
// expired or unknown RESERVATION-TOKEN).
var logNoRelayPort = []string{
	"508: Cannot create socket ",
	"508: Cannot create relay socket ",
	"508: Insufficient Capacity ",
}

// Line counts one log line.
func (c *LogCounter) Line(line string) {
	i := strings.Index(line, logAllocateError)
	if i < 0 {
		return
	}
	rest := line[i+len(logAllocateError):]
	var reason string
	switch {
	case strings.HasPrefix(rest, logBandwidth):
		reason = RefusedCapacity // bps-capacity fully reserved
	case strings.HasPrefix(rest, logQuota):
		reason = RefusedQuotaUser
		if c.TotalQuota > 0 && c.Allocations != nil && c.Allocations() >= float64(c.TotalQuota) {
			reason = RefusedQuotaTotal
		}
	case hasAnyPrefix(rest, logNoRelayPort):
		reason = RefusedCapacity // no relay port left
	default:
		return
	}
	c.mu.Lock()
	if c.refused == nil {
		c.refused = map[string]float64{}
	}
	c.refused[reason]++
	c.mu.Unlock()
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// maxLogLine is the longest line Consume looks at. coturn's lines are far
// shorter (a username or realm is at most 512 bytes); a longer one is
// skipped to its end, uncounted, and counting goes on with the next line.
const maxLogLine = 16 << 10

// Consume counts every line of r until it ends; the lines are dropped.
// It reads until r ends, whatever it holds, so coturn never blocks on a
// full pipe.
func (c *LogCounter) Consume(r io.Reader) {
	br := bufio.NewReaderSize(r, maxLogLine)
	skipping := false
	for {
		b, err := br.ReadSlice('\n')
		switch {
		case err == bufio.ErrBufferFull:
			skipping = true // too long: drop it to its newline
			continue
		case skipping:
			skipping = false // the tail of a skipped line
		case len(b) > 0:
			c.Line(string(b))
		}
		if err != nil && err != bufio.ErrBufferFull {
			_, _ = io.Copy(io.Discard, r)
			return
		}
	}
}

// Take returns the refusals counted since the last call and resets them.
func (c *LogCounter) Take() map[string]float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.refused
	c.refused = nil
	return out
}
