// Package main implements a TLS sidecar process that provides
// browser-fingerprinted TLS connections for a Python MITM proxy.
//
// # Why a separate process?
//
// Python's ssl module produces a trivially detectable TLS fingerprint.
// Bot-detection systems (Akamai, Cloudflare, PerimeterX) compare the
// ClientHello against known browser fingerprints and block mismatches.
// This sidecar uses utls (https://github.com/refraction-networking/utls)
// to build the upstream ClientHello from the browser's captured
// ClientHello — including cipher suites, extension order, key-share
// groups, ALPN, and (where supported) ECH/ALPS/compress_certificate.
//
// The capture is browser-agnostic: Firefox, Chrome, or anything else that
// speaks TLS is handled by the same path.  The HelloChrome_Auto preset is
// only a fallback for clients that do not send a captured hello.
//
// # Architecture
//
// The Python proxy connects to this sidecar over a local TCP socket.
// Each connection carries exactly one command:
//
//	CONNECT host:port [socks5://proxy:port] [sid=<hex>] [resume=auto|off] [hello=<base64>]\n
//	  → OK <negotiated-alpn> [resumed=0|1]\n   (success — bidirectional pipe follows)
//	  → ERR <message>\n          (failure — connection closed)
//
//	PING\n               → PONG\n   (health check)
//	STATS\n              → {"active_conns":...}\n  (JSON metrics)
//	CLOSESESSION sid=<hex>\n → OK\n (drop a session's TLS ticket caches)
//
// The optional CONNECT tokens are order-independent: "sid=", "resume=",
// and "hello=" are labelled, the proxy URL is positional.  "sid" identifies
// the logical proxy session and scopes TLS session-ticket resumption to
// "<sid>|<exit>", so a session resumes its own tickets to a host over the
// same SOCKS exit but never resumes across sessions or exits.  A CONNECT
// without "sid=" does a fresh full handshake (no resumption).
//
// "hello" is the full TLS record of the browser's ClientHello, base64
// encoded.  The sidecar parses it into a utls ClientHelloSpec and generates
// a fresh handshake with the same static structure.  "resume=off" forces a
// full handshake even when a cached origin ticket exists; "auto" is the
// default.  The response reports whether the origin handshake actually
// resumed, so the Python side can align browser and sidecar state.
//
// After a successful CONNECT, the sidecar holds the TLS session open
// and pipes plaintext bytes between the Python proxy and the encrypted
// target.  The Python side sees a raw TCP stream and handles HTTP/1.1
// or HTTP/2 framing itself.
//
// ALPN comes from the captured browser ClientHello.  The OK response
// reports which protocol the target actually selected so the Python
// proxy can offer matching ALPN to the browser during its own MITM
// handshake.
//
// # Lifecycle
//
// The sidecar prints "READY <addr>\n" to stdout when the listener is
// ready.  The Python SidecarManager reads this line to learn the
// bound address.  On SIGTERM/SIGINT the sidecar stops accepting,
// drains active connections (up to 5 s), and exits.
//
// # Building
//
//	go build -o tls-sidecar .
//
// # Usage
//
//	./tls-sidecar --listen 127.0.0.1:0 --connect-timeout 30s
package main

import (
	"bufio"
	"container/list"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	tls "github.com/refraction-networking/utls"
)

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

// Config holds all tunable parameters for the sidecar.
// Values are populated from command-line flags in main().
type Config struct {
	ListenAddr       string          // "host:port" to bind (port 0 = OS-assigned)
	ReadTimeout      time.Duration   // max time to read the command line from Python
	WriteTimeout     time.Duration   // max time to write a response line to Python
	ConnectTimeout   time.Duration   // TCP + SOCKS5 + TLS handshake budget
	IdleTimeout      time.Duration   // inactivity timeout for the bidirectional pipe
	BufferSize       int             // size of the copy buffer (bytes)
	MaxConns         int64           // 0 = unlimited concurrent connections
	Insecure         bool            // skip TLS certificate verification
	ShutdownCh       <-chan struct{} // closed on SIGTERM/SIGINT to interrupt active pipes
	PipeWriteTimeout time.Duration
}

// Per-session TLS session-ticket caching.
//
// A single sidecar process is shared across every SessionProxy and every
// SOCKS exit, and a crypto/tls ClientSessionCache is keyed only by
// ServerName.  One *shared* cache would let a connection resume a ticket
// that was established over a different logical session or a different
// SOCKS exit IP — which (a) links otherwise-independent sessions and
// (b) is itself anomalous (a ticket replayed from a new source IP).
//
// But disabling resumption entirely is *also* a fingerprint signal: a real
// browser resumes sessions to hosts it has already seen, so a client that
// always does a full handshake stands out to advanced fingerprinting.
//
// The fix is scoped caches: each logical proxy session gets its own cache,
// further scoped by SOCKS exit, so resumption happens within "same session
// + same exit" (realistic) and never crosses a session or an exit
// boundary (isolation).  The scope key is "<sessionID>|<exit>"; the Python
// side sends the session id as a "sid=" token on the CONNECT command, and
// drops the whole session's caches via CLOSESESSION when the proxy stops.
//
// Memory is bounded two ways: each scope's cache is an LRU of at most
// perSessionTickets tickets, and the number of live scopes is itself an
// LRU capped at maxSessionScopes (the least-recently-used scope is evicted,
// after which connections in that scope simply fall back to a full
// handshake).  This keeps a large, churning proxy pool from growing caches
// without limit.
const (
	maxSessionScopes  = 256 // distinct (session,exit) scopes kept at once
	perSessionTickets = 32  // resumption tickets retained per scope
)

type cacheEntry struct {
	key   string
	cache tls.ClientSessionCache
}

type sessionCacheStore struct {
	mu      sync.Mutex
	max     int
	ll      *list.List               // front = most-recently-used
	entries map[string]*list.Element // key -> *list.Element(*cacheEntry)
}

func newSessionCacheStore(max int) *sessionCacheStore {
	return &sessionCacheStore{
		max:     max,
		ll:      list.New(),
		entries: make(map[string]*list.Element),
	}
}

// get returns the cache for a scope key, creating it on first use and
// evicting the least-recently-used scope if over capacity.
func (s *sessionCacheStore) get(key string) tls.ClientSessionCache {
	s.mu.Lock()
	defer s.mu.Unlock()

	if el, ok := s.entries[key]; ok {
		s.ll.MoveToFront(el)
		return el.Value.(*cacheEntry).cache
	}

	c := tls.NewLRUClientSessionCache(perSessionTickets)
	el := s.ll.PushFront(&cacheEntry{key: key, cache: c})
	s.entries[key] = el

	for s.ll.Len() > s.max {
		back := s.ll.Back()
		if back == nil {
			break
		}
		s.ll.Remove(back)
		delete(s.entries, back.Value.(*cacheEntry).key)
	}
	return c
}

// dropSession evicts every scope belonging to a session (across all exits),
// so a finished session's resumption tickets don't linger.  Best-effort:
// scopes also age out via the LRU if CLOSESESSION never arrives.
func (s *sessionCacheStore) dropSession(sessionID string) {
	prefix := sessionID + "|"
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, el := range s.entries {
		if strings.HasPrefix(k, prefix) {
			s.ll.Remove(el)
			delete(s.entries, k)
		}
	}
}

var sessionCaches = newSessionCacheStore(maxSessionScopes)

// ---------------------------------------------------------------------------
// Buffer pool — avoids per-connection heap allocation under load
// ---------------------------------------------------------------------------

// bufPool recycles copy buffers used by the bidirectional pipe.
//
// Each CONNECT session needs two buffers (one per direction), each
// cfg.BufferSize bytes (default 64 KB).  Under high concurrency
// (hundreds of active connections) the allocation pressure is
// significant: 200 connections × 2 × 64 KB = 25 MB of short-lived
// buffers that churn through the GC.
//
// sync.Pool amortises this by reusing buffers across connections.
// The pool is lazily sized: it starts empty and grows as connections
// arrive, then shrinks naturally as the GC reclaims idle entries.
//
// We store *[]byte (pointer to slice) because sync.Pool works best
// with pointer types — storing a bare []byte would cause an allocation
// for the interface conversion on every Put.
var bufPool sync.Pool

// getBuf returns a buffer of at least `size` bytes from the pool,
// allocating a new one if the pool is empty or the pooled buffer is
// too small.
func getBuf(size int) *[]byte {
	if v := bufPool.Get(); v != nil {
		bp := v.(*[]byte)
		if cap(*bp) >= size {
			*bp = (*bp)[:size]
			return bp
		}
		// Pooled buffer is too small (config changed?), discard it
	}
	buf := make([]byte, size)
	return &buf
}

// putBuf returns a buffer to the pool for reuse.
func putBuf(bp *[]byte) {
	bufPool.Put(bp)
}

// ---------------------------------------------------------------------------
// Metrics — lock-free counters for operational visibility
// ---------------------------------------------------------------------------

// Metrics tracks operational counters using atomic integers.
// All fields are safe for concurrent access without locks.
type Metrics struct {
	ActiveConns   atomic.Int64 // currently open CONNECT pipes
	TotalConns    atomic.Int64 // lifetime CONNECT count
	TotalBytes    atomic.Int64 // total bytes piped (both directions)
	TLSHandshakes atomic.Int64 // successful TLS handshakes
	TLSErrors     atomic.Int64 // failed TLS handshakes
	SOCKSConns    atomic.Int64 // successful SOCKS5 connections
	StartTime     time.Time    // process start time (for uptime)
}

// StatsSnapshot is the JSON-serialisable form of Metrics,
// returned by the STATS command.
type StatsSnapshot struct {
	ActiveConns   int64   `json:"active_conns"`
	TotalConns    int64   `json:"total_conns"`
	TotalBytes    int64   `json:"total_bytes"`
	TLSHandshakes int64   `json:"tls_handshakes"`
	TLSErrors     int64   `json:"tls_errors"`
	SOCKSConns    int64   `json:"socks_conns"`
	UptimeSeconds float64 `json:"uptime_seconds"`
	Goroutines    int     `json:"goroutines"`
}

// Snapshot returns a point-in-time copy of all metrics.
func (m *Metrics) Snapshot() StatsSnapshot {
	return StatsSnapshot{
		ActiveConns:   m.ActiveConns.Load(),
		TotalConns:    m.TotalConns.Load(),
		TotalBytes:    m.TotalBytes.Load(),
		TLSHandshakes: m.TLSHandshakes.Load(),
		TLSErrors:     m.TLSErrors.Load(),
		SOCKSConns:    m.SOCKSConns.Load(),
		UptimeSeconds: time.Since(m.StartTime).Seconds(),
		Goroutines:    runtime.NumGoroutine(),
	}
}

// Global metrics instance, shared by all goroutines.
var metrics = Metrics{StartTime: time.Now()}

// ---------------------------------------------------------------------------
// Structured logging — emitted in a form the Python sidecar manager
// re-emits as native LogRecords (preserving level + caller info).
// ---------------------------------------------------------------------------

// logf emits a log line carrying level, caller function, caller line,
// and message — pipe-separated so the Python side can parse it back into
// a LogRecord whose funcName/lineno match the Go call site.
//
// Format:  LOG|<LEVEL>|<func>|<line>|<message>
//
// Pipe is chosen as the separator because Go log messages here never
// contain it.  runtime.Caller(1) captures the immediate caller (the
// actual log site, not this helper).  The package prefix is trimmed so
// "main.dialSOCKS5" becomes "dialSOCKS5", matching what Python's
// formatter would render for a real Python function.
//
// Newlines in the message are flattened to spaces so each LOG line on
// stderr corresponds to exactly one Python LogRecord.
func logf(level, format string, args ...any) {
	fn, line := "?", 0
	if pc, _, ln, ok := runtime.Caller(1); ok {
		line = ln
		if f := runtime.FuncForPC(pc); f != nil {
			name := f.Name()
			if i := strings.LastIndex(name, "."); i >= 0 {
				name = name[i+1:]
			}
			fn = name
		}
	}
	msg := fmt.Sprintf(format, args...)
	msg = strings.ReplaceAll(msg, "\n", " ")
	log.Printf("LOG|%s|%s|%d|%s", level, fn, line, msg)
}

// ---------------------------------------------------------------------------
// SOCKS5 dialer
// ---------------------------------------------------------------------------

// dialSOCKS5 establishes a TCP connection through a SOCKS5 proxy to
// the target host and port.  Only the "no authentication" method
// (0x00) is supported.
//
// The context deadline is respected for both the proxy connection and
// the SOCKS5 handshake.  On success the returned net.Conn is ready for
// application-level I/O (TLS handshake in our case).
func dialSOCKS5(ctx context.Context, p socks5Proxy, targetHost string, targetPort int) (net.Conn, error) {
	proxyAddr := p.addr
	// SOCKS5 uses a single byte for domain length — enforce the limit
	// early so we get a clear error instead of a truncated domain.
	if len(targetHost) > 255 {
		return nil, fmt.Errorf("socks5: domain too long (%d bytes, max 255)", len(targetHost))
	}

	// Derive dialer timeout from context deadline so the caller's
	// overall ConnectTimeout budget is respected end-to-end.
	d := net.Dialer{}
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, context.DeadlineExceeded
		}
		d.Timeout = remaining
	} else {
		d.Timeout = 15 * time.Second
	}

	logf("DEBUG", "socks5: dialing proxy %s for target %s:%d", proxyAddr, targetHost, targetPort)
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5 dial %s: %w", proxyAddr, err)
	}
	// Apply context deadline to the SOCKS5 handshake reads/writes.
	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
	}

	// --- Greeting: method selection (RFC 1928 §3) ---
	// Offer no-auth always; add user/pass (0x02) when we have credentials.
	// Byte-for-byte identical to the Python client's greeting:
	//   creds    -> 05 02 00 02   (NMETHODS=2, methods = no-auth, user/pass)
	//   no creds -> 05 01 00      (NMETHODS=1, methods = no-auth)
	var greeting []byte
	if p.hasAuth {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5 handshake write: %w", err)
	}

	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5 handshake read: %w", err)
	}
	if resp[0] != 0x05 {
		conn.Close()
		return nil, fmt.Errorf("socks5: bad version 0x%02x in method selection reply (RFC 1928 §3 requires 0x05)", resp[0])
	}
	method := resp[1]
	switch method {
	case 0xFF:
		conn.Close()
		logf("WARN", "socks5: proxy %s rejected all offered auth methods for %s:%d", proxyAddr, targetHost, targetPort)
		return nil, errors.New("socks5: server rejected all offered auth methods")
	case 0x00:
		if p.hasAuth {
			logf("DEBUG", "socks5: proxy %s selected no-auth despite credentials being offered", proxyAddr)
		}
	case 0x02:
		if !p.hasAuth {
			conn.Close()
			return nil, errors.New("socks5: server selected user/pass auth but no credentials were supplied")
		}
		// --- RFC 1929 §2: user/pass sub-negotiation ---
		// VER=0x01, ULEN, uname, PLEN, passwd.
		uname := []byte(p.username)
		passwd := []byte(p.password)
		authPkt := make([]byte, 0, 3+len(uname)+len(passwd))
		authPkt = append(authPkt, 0x01, byte(len(uname)))
		authPkt = append(authPkt, uname...)
		authPkt = append(authPkt, byte(len(passwd)))
		authPkt = append(authPkt, passwd...)
		if _, err := conn.Write(authPkt); err != nil {
			conn.Close()
			return nil, fmt.Errorf("socks5 auth write: %w", err)
		}
		authResp := make([]byte, 2)
		if _, err := io.ReadFull(conn, authResp); err != nil {
			conn.Close()
			return nil, fmt.Errorf("socks5 auth read: %w", err)
		}
		if authResp[0] != 0x01 {
			conn.Close()
			return nil, fmt.Errorf("socks5 auth: bad sub-negotiation version 0x%02x (RFC 1929 §2 requires 0x01)", authResp[0])
		}
		if authResp[1] != 0x00 {
			conn.Close()
			logf("WARN", "socks5: proxy %s rejected credentials (status=0x%02x)", proxyAddr, authResp[1])
			return nil, fmt.Errorf("socks5 auth: server rejected credentials (status 0x%02x)", authResp[1])
		}
	default:
		conn.Close()
		return nil, fmt.Errorf("socks5: server selected unsupported method 0x%02x", method)
	}

	// --- CONNECT request: domain-name address type (0x03) ---
	domain := []byte(targetHost)
	req := make([]byte, 0, 7+len(domain))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(domain)))
	req = append(req, domain...)
	portBytes := make([]byte, 2)
	binary.BigEndian.PutUint16(portBytes, uint16(targetPort))
	req = append(req, portBytes...)

	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5 connect write: %w", err)
	}

	// --- CONNECT response ---
	respHdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, respHdr); err != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5 connect read: %w", err)
	}
	// Validation order matches the Python client: version, then RSV, then
	// the REP error code.
	if respHdr[0] != 0x05 {
		conn.Close()
		return nil, fmt.Errorf("socks5: bad version 0x%02x in CONNECT reply (RFC 1928 §6 requires 0x05)", respHdr[0])
	}
	if respHdr[2] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("socks5: non-zero RSV byte 0x%02x in CONNECT reply (RFC 1928 §6 requires 0x00)", respHdr[2])
	}
	if respHdr[1] != 0x00 {
		conn.Close()
		// Full SOCKS5 error code map (RFC 1928 §6)
		errMsgs := map[byte]string{
			1: "general failure",
			2: "not allowed by ruleset",
			3: "network unreachable",
			4: "host unreachable",
			5: "connection refused",
			6: "TTL expired",
			7: "command not supported",
			8: "address type not supported",
		}
		msg := errMsgs[respHdr[1]]
		if msg == "" {
			msg = fmt.Sprintf("unknown error code %d", respHdr[1])
		}
		logf("WARN", "socks5: proxy %s CONNECT to %s:%d failed: %s (code=0x%02x)",
			proxyAddr, targetHost, targetPort, msg, respHdr[1])
		return nil, fmt.Errorf("socks5: %s", msg)
	}

	// --- Drain the bound address field ---
	// The proxy tells us its outbound address/port, which we don't
	// need but must read to leave the stream in a clean state.
	var drainErr error
	switch respHdr[3] {
	case 0x01: // IPv4 (4 bytes) + port (2 bytes)
		_, drainErr = io.ReadFull(conn, make([]byte, 6))
	case 0x03: // Domain: 1-byte length + domain + 2-byte port
		lenBuf := make([]byte, 1)
		if _, drainErr = io.ReadFull(conn, lenBuf); drainErr == nil {
			_, drainErr = io.ReadFull(conn, make([]byte, int(lenBuf[0])+2))
		}
	case 0x04: // IPv6 (16 bytes) + port (2 bytes)
		_, drainErr = io.ReadFull(conn, make([]byte, 18))
	default:
		drainErr = fmt.Errorf("unknown address type 0x%02x", respHdr[3])
	}
	if drainErr != nil {
		conn.Close()
		return nil, fmt.Errorf("socks5 drain bound addr: %w", drainErr)
	}

	// Clear the handshake deadline — the connection is now ready for
	// the caller's TLS handshake, which sets its own deadlines.
	conn.SetDeadline(time.Time{})
	metrics.SOCKSConns.Add(1)
	logf("DEBUG", "socks5: tunnel established via %s to %s:%d", proxyAddr, targetHost, targetPort)
	return conn, nil
}

// ---------------------------------------------------------------------------
// Captured-ClientHello TLS handshake
// ---------------------------------------------------------------------------

// fallbackClientHelloSpec is used only when the Python side could not
// capture the browser's ClientHello (e.g. an old client or a non-TLS
// probe).  It preserves the previous Chrome behaviour so existing callers
// keep working; normal connections use the captured browser hello.
func fallbackClientHelloSpec() (tls.ClientHelloSpec, error) {
	spec, err := tls.UTLSIdToSpec(tls.HelloChrome_Auto)
	if err != nil {
		return spec, err
	}
	spec.Extensions = append(spec.Extensions, &tls.UtlsPreSharedKeyExtension{})
	return spec, nil
}

// specSupportsTLS13 reports whether the captured spec advertises TLS 1.3.
//
// After FromRaw, TLSVersMax is zero whenever a supported_versions
// extension is present: uTLS defers version selection to SetTLSVers, which
// parses the extension.  Checking the numeric field alone would therefore
// miss every TLS 1.3 capture, so inspect the parsed extension too.
func specSupportsTLS13(spec *tls.ClientHelloSpec) bool {
	if spec.TLSVersMax >= tls.VersionTLS13 {
		return true
	}
	for _, ext := range spec.Extensions {
		versions, ok := ext.(*tls.SupportedVersionsExtension)
		if !ok {
			continue
		}
		for _, version := range versions.Versions {
			if version == tls.VersionTLS13 {
				return true
			}
		}
	}
	return false
}

// clientHelloSpecFromCapture turns a captured TLS record into a utls
// ClientHelloSpec.  It preserves the browser's static structure (cipher
// suites, extension order, groups, sigalgs, ALPN, etc.) and replaces the
// captured PSK extension with the sidecar's own resumption extension.
//
// A fresh spec is built per handshake: ApplyPreset binds per-connection
// state onto the extension objects, so specs must not be shared.
func clientHelloSpecFromCapture(raw []byte) (tls.ClientHelloSpec, error) {
	fp := &tls.Fingerprinter{AllowBluntMimicry: true}
	specPtr, err := fp.RawClientHello(raw)
	if err != nil {
		return tls.ClientHelloSpec{}, fmt.Errorf("fingerprint captured ClientHello: %w", err)
	}
	spec := *specPtr

	// The captured PSK identity/binder belongs to the browser↔MITM session.
	// It is not valid for the origin.  Drop it and append our own real PSK
	// extension, driven by the sidecar's origin session cache.
	kept := spec.Extensions[:0]
	for _, ext := range spec.Extensions {
		switch ext.(type) {
		case *tls.FakePreSharedKeyExtension, *tls.UtlsPreSharedKeyExtension:
			continue
		}
		kept = append(kept, ext)
	}
	spec.Extensions = kept

	// TLS 1.3 resumption needs psk_key_exchange_modes and a final
	// pre_shared_key extension.  Captured Firefox/Chrome hellos already
	// have the modes extension; add it only if a future client omits it.
	if specSupportsTLS13(&spec) {
		hasModes := false
		for _, ext := range spec.Extensions {
			if _, ok := ext.(*tls.PSKKeyExchangeModesExtension); ok {
				hasModes = true
				break
			}
		}
		if !hasModes {
			spec.Extensions = append(spec.Extensions, &tls.PSKKeyExchangeModesExtension{
				Modes: []uint8{tls.PskModeDHE},
			})
		}
		spec.Extensions = append(spec.Extensions, &tls.UtlsPreSharedKeyExtension{})
	}

	return spec, nil
}

func clientHelloSpec(helloBytes []byte) (tls.ClientHelloSpec, error) {
	if len(helloBytes) == 0 {
		logf("DEBUG", "tls: no captured ClientHello; using fallback Chrome spec")
		return fallbackClientHelloSpec()
	}
	return clientHelloSpecFromCapture(helloBytes)
}

// noResumeCache refuses to offer a cached ticket for a single handshake but
// still stores the new ticket the origin issues.  Used for resume=off so the
// sidecar does a full handshake when the browser did, while keeping the cache
// warm for the next connection.
type noResumeCache struct {
	underlying tls.ClientSessionCache
}

func (c noResumeCache) Get(string) (*tls.ClientSessionState, bool) {
	return nil, false
}

func (c noResumeCache) Put(key string, state *tls.ClientSessionState) {
	if c.underlying != nil {
		c.underlying.Put(key, state)
	}
}

// ---------------------------------------------------------------------------

// tlsHandshake wraps an existing TCP connection in a utls.UConn whose
// ClientHello is built from the browser's captured hello.  The function is
// browser-agnostic: the captured bytes are the source of truth.
//
// Returns the utls connection, the negotiated ALPN string, whether the
// origin handshake resumed, and any error.  On error the connection is
// closed and the caller must NOT close it again (utls.UConn.Close releases
// internal state).
func tlsHandshake(
	ctx context.Context,
	conn net.Conn,
	hostname string,
	insecure bool,
	cache tls.ClientSessionCache,
	helloBytes []byte,
	resume bool,
) (*tls.UConn, string, bool, error) {
	if !resume && cache != nil {
		cache = noResumeCache{underlying: cache}
	}

	logf("DEBUG", "tls: starting handshake with %s (capture=%t resume=%t)",
		hostname, len(helloBytes) > 0, resume)
	uconn := tls.UClient(conn, &tls.Config{
		ServerName:         hostname,
		InsecureSkipVerify: insecure,
		// Per-session/exit cache (may be nil — e.g. a client that sends no
		// sid — in which case no ticket is stored or offered and this is a
		// fresh full handshake).  Scoping is enforced by the caller via the
		// scope key; see sessionCacheStore.
		ClientSessionCache: cache,
		// Omit the appended pre_shared_key extension when there is no cached
		// ticket to offer, instead of erroring on the empty PSK.  A first
		// hello looks fresh; a resumed hello carries the PSK.
		OmitEmptyPsk: true,
	}, tls.HelloCustom)

	spec, err := clientHelloSpec(helloBytes)
	if err != nil {
		conn.Close()
		return nil, "", false, fmt.Errorf("build client hello spec %s: %w", hostname, err)
	}
	if err := uconn.ApplyPreset(&spec); err != nil {
		conn.Close()
		return nil, "", false, fmt.Errorf("apply client hello spec %s: %w", hostname, err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		uconn.SetDeadline(deadline)
	}

	if err := uconn.Handshake(); err != nil {
		metrics.TLSErrors.Add(1)
		logf("WARN", "tls: handshake failed with %s: %v", hostname, err)
		uconn.Close() // releases utls internal state + underlying conn
		return nil, "", false, fmt.Errorf("tls handshake %s: %w", hostname, err)
	}
	metrics.TLSHandshakes.Add(1)

	// Clear the handshake deadline — the pipe sets per-read deadlines.
	uconn.SetDeadline(time.Time{})

	state := uconn.ConnectionState()
	alpn := state.NegotiatedProtocol
	if alpn == "" {
		alpn = "http/1.1" // no ALPN negotiated → assume HTTP/1.1
	}
	logf("DEBUG", "tls: handshake complete with %s: alpn=%s resumed=%v version=0x%04x cipher=0x%04x",
		hostname, alpn, state.DidResume, state.Version, state.CipherSuite)
	return uconn, alpn, state.DidResume, nil
}

// ---------------------------------------------------------------------------
// Connection handler — dispatches CONNECT / PING / STATS
// ---------------------------------------------------------------------------

// maxCommandLineLen caps the maximum length of a command line to
// prevent a malicious client from forcing unbounded memory allocation.
// ReadSlice will return bufio.ErrBufferFull if the line exceeds the
// buffer size.
const maxCommandLineLen = 65536

// handleConn reads a single command from the local connection and
// dispatches to the appropriate handler.
//
// Only CONNECT commands contribute to the active/total connection
// metrics.  PING and STATS are lightweight control-plane operations
// that don't inflate the counters.
func handleConn(conn net.Conn, cfg Config) {
	// Read the command line with a capped buffer to prevent unbounded
	// allocation from a malicious or misbehaving client.
	conn.SetReadDeadline(time.Now().Add(cfg.ReadTimeout))
	reader := bufio.NewReaderSize(conn, maxCommandLineLen)
	lineBytes, err := reader.ReadSlice('\n')
	if err != nil {
		// ErrBufferFull means line exceeded maxCommandLineLen — reject.
		// Any other error (EOF, timeout) also means we can't proceed.
		if errors.Is(err, bufio.ErrBufferFull) {
			logf("WARN", "handleConn: command line exceeded %d bytes from %s", maxCommandLineLen, conn.RemoteAddr())
			writeResp(conn, cfg, "ERR command line too long\n")
		} else {
			logf("DEBUG", "handleConn: read error from %s: %v", conn.RemoteAddr(), err)
		}
		conn.Close()
		return
	}
	conn.SetReadDeadline(time.Time{})

	line := strings.TrimSpace(string(lineBytes))
	fields := strings.Fields(line)
	if len(fields) == 0 {
		conn.Close()
		return
	}

	switch strings.ToUpper(fields[0]) {
	case "PING":
		writeResp(conn, cfg, "PONG\n")
		conn.Close()

	case "STATS":
		data, _ := json.Marshal(metrics.Snapshot())
		writeResp(conn, cfg, string(data)+"\n")
		conn.Close()

	case "CLOSESESSION":
		// CLOSESESSION sid=<hex> — drop a finished session's cached
		// resumption tickets (across all exits) so they don't linger.
		// Control plane; doesn't touch connection counters.
		var sid string
		for _, f := range fields[1:] {
			if strings.HasPrefix(f, "sid=") {
				sid = strings.TrimPrefix(f, "sid=")
			}
		}
		if sid != "" {
			sessionCaches.dropSession(sid)
		}
		writeResp(conn, cfg, "OK\n")
		conn.Close()

	case "CONNECT":
		// Only CONNECT increments metrics — PING/STATS are control
		// plane and shouldn't inflate the connection counters.
		metrics.ActiveConns.Add(1)
		metrics.TotalConns.Add(1)
		doConnect(conn, reader, fields, cfg)
		// doConnect closes conn via pipe() or on error path
		metrics.ActiveConns.Add(-1)

	default:
		logf("WARN", "handleConn: unknown command %q from %s", fields[0], conn.RemoteAddr())
		writeResp(conn, cfg, fmt.Sprintf("ERR unknown command: %s\n", fields[0]))
		conn.Close()
	}
}

// parseTarget parses a CONNECT target into host and numeric port.
// Returns an error if the port is invalid rather than falling through
// silently to a default.
func parseTarget(target string) (host string, port int, err error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		// No port — default to 443. Strip brackets for bare IPv6 like "[::1]".
		host = strings.TrimSuffix(strings.TrimPrefix(target, "["), "]")
		if host == "" {
			return "", 0, fmt.Errorf("empty hostname in target %q", target)
		}
		return host, 443, nil
	}
	if host == "" {
		return "", 0, fmt.Errorf("empty hostname in target %q", target)
	}
	port, err = net.LookupPort("tcp", portStr)
	if err != nil {
		return "", 0, fmt.Errorf("invalid port %q: %w", portStr, err)
	}
	return host, port, nil
}

// socks5Proxy is a parsed SOCKS5 endpoint.  It mirrors the feature set of
// the Python Socks5Client: a host:port plus optional RFC 1929
// username/password credentials.  addr never contains credentials, so it
// is safe to log; username/password must never be logged.
type socks5Proxy struct {
	addr     string // host:port (no credentials)
	username string
	password string
	hasAuth  bool
}

// redactProxyURL strips any userinfo from a proxy URL so credentials never
// reach logs or the client-facing ERR response.  Best-effort: it works on
// both well-formed and partially-malformed URLs by editing the text between
// "://" and the last "@".
func redactProxyURL(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		i = -3 // pretend the scheme delimiter ended at index 0
	}
	at := strings.LastIndex(raw, "@")
	if at > i+3 {
		return raw[:i+3] + "***@" + raw[at+1:]
	}
	return raw
}

// parseSOCKS5Proxy parses a SOCKS5 proxy URL into a socks5Proxy.
//
// Grammar (kept identical to the Python Socks5Client / the future
// _socks5.py normalizer):
//
//	socks5://[user[:pass]@]host:port      (socks5h and socks aliases accepted)
//
// url.Parse percent-decodes the userinfo, matching Python's
// urllib.parse.unquote, so a normalizer that percent-encodes delimiter
// characters yields byte-identical credentials on both sides.  socks5 and
// socks5h are treated the same here because the dialer always sends the
// target as a domain name (ATYP=0x03), i.e. DNS is resolved at the exit
// regardless of the "h".
func parseSOCKS5Proxy(raw string) (socks5Proxy, error) {
	var p socks5Proxy
	u, err := url.Parse(raw)
	if err != nil {
		return p, fmt.Errorf("invalid proxy URL %q: %w", redactProxyURL(raw), err)
	}
	if u.Scheme != "socks5" && u.Scheme != "socks5h" && u.Scheme != "socks" {
		return p, fmt.Errorf("unsupported proxy scheme %q (want socks5)", u.Scheme)
	}
	hostport := u.Host
	if hostport == "" {
		return p, fmt.Errorf("proxy URL %q has no host", redactProxyURL(raw))
	}
	// Ensure we have a port
	if _, _, err := net.SplitHostPort(hostport); err != nil {
		return p, fmt.Errorf("proxy URL %q missing port: %w", redactProxyURL(raw), err)
	}
	p.addr = hostport

	// RFC 1929 credentials, if present.  Username-only ("user@host") is
	// valid and yields an empty password, matching the Python client.
	if u.User != nil {
		p.username = u.User.Username()
		p.password, _ = u.User.Password()
		p.hasAuth = true
		// RFC 1929 §2: ULEN/PLEN are single bytes (max 255); the username
		// must be non-empty.  Same validation as the Python client.
		if len(p.username) == 0 || len(p.username) > 255 || len(p.password) > 255 {
			return p, fmt.Errorf("socks5 username/password must be 1-255 bytes each")
		}
	}
	return p, nil
}

// doConnect handles the CONNECT command:
//  1. Parse target host:port and optional SOCKS5 proxy URL / captured hello
//  2. Establish TCP connection (direct or via SOCKS5)
//  3. Perform TLS handshake using the browser's captured ClientHello
//  4. Report negotiated ALPN and resumption state to the Python side
//  5. Enter bidirectional plaintext pipe
func doConnect(conn net.Conn, reader *bufio.Reader, fields []string, cfg Config) {
	defer func() {
		if conn != nil {
			conn.Close()
		}
	}()

	if len(fields) < 2 {
		writeResp(conn, cfg, "ERR CONNECT requires host:port\n")
		return
	}

	target := fields[1]
	host, port, err := parseTarget(target)
	if err != nil {
		writeResp(conn, cfg, fmt.Sprintf("ERR %s\n", err))
		return
	}

	var socksProxy socks5Proxy
	var haveProxy bool
	// Parse optional trailing tokens after the target: a SOCKS5 proxy URL
	// (positional), a session id ("sid=<hex>"), a resumption policy
	// ("resume=auto|off"), and the browser's captured ClientHello
	// ("hello=<base64 TLS record>").  Order is irrelevant.
	var rawProxy, sessionID, helloBase64, resumeMode string
	for _, f := range fields[2:] {
		switch {
		case strings.HasPrefix(f, "sid="):
			sessionID = strings.TrimPrefix(f, "sid=")
		case strings.HasPrefix(f, "hello="):
			helloBase64 = strings.TrimPrefix(f, "hello=")
		case strings.HasPrefix(f, "resume="):
			resumeMode = strings.TrimPrefix(f, "resume=")
		case rawProxy == "":
			rawProxy = f
		}
	}
	if rawProxy != "" {
		socksProxy, err = parseSOCKS5Proxy(rawProxy)
		if err != nil {
			// err is already redacted by parseSOCKS5Proxy.
			writeResp(conn, cfg, fmt.Sprintf("ERR %s\n", err))
			return
		}
		haveProxy = true
	}

	// "hello" is the full TLS record from the browser's ClientHello.  It is
	// the source of the upstream fingerprint; no browser-specific preset is
	// involved.  Missing hello is tolerated for backward compatibility and
	// falls back to the Chrome preset inside clientHelloSpec().
	var helloBytes []byte
	if helloBase64 != "" {
		helloBytes, err = base64.StdEncoding.DecodeString(helloBase64)
		if err != nil {
			writeResp(conn, cfg, "ERR invalid hello capture\n")
			return
		}
		if len(helloBytes) > maxCommandLineLen {
			writeResp(conn, cfg, "ERR hello capture too large\n")
			return
		}
	}

	// resumption policy: "auto" may use the sidecar's own origin ticket;
	// "off" forces a full handshake but still caches the new ticket.  The
	// browser's captured PSK is never used here — it belongs to the
	// browser↔MITM session, not to this origin connection.
	resume := resumeMode != "off"

	ctx, cancel := context.WithTimeout(context.Background(), cfg.ConnectTimeout)
	defer cancel()

	var targetConn net.Conn
	if haveProxy {
		// Log the exit address only — never the credentials.
		logf("INFO", "connect: %s via socks5 %s (auth=%t)", target, socksProxy.addr, socksProxy.hasAuth)
		targetConn, err = dialSOCKS5(ctx, socksProxy, host, port)
	} else {
		logf("INFO", "connect: %s (direct)", target)
		targetConn, err = (&net.Dialer{}).DialContext(ctx, "tcp",
			net.JoinHostPort(host, fmt.Sprintf("%d", port)))
	}
	if err != nil {
		logf("WARN", "connect: dial %s failed: %v", target, err)
		writeResp(conn, cfg, fmt.Sprintf("ERR %s\n", err))
		return
	}

	// Scope TLS session resumption to this logical session + SOCKS exit.
	// No session id (old client) => nil cache => fresh full handshake.
	var scopeCache tls.ClientSessionCache
	if sessionID != "" {
		exit := "direct"
		if haveProxy {
			exit = socksProxy.addr
		}
		scopeCache = sessionCaches.get(sessionID + "|" + exit)
	}

	tlsConn, alpn, resumed, err := tlsHandshake(
		ctx, targetConn, host, cfg.Insecure, scopeCache, helloBytes, resume,
	)
	if err != nil {
		logf("WARN", "connect: TLS failed for %s: %v", target, err)
		writeResp(conn, cfg, fmt.Sprintf("ERR %s\n", err))
		return // tlsHandshake already closed targetConn
	}
	resumedCode := 0
	if resumed {
		resumedCode = 1
	}
	defer func() {
		if tlsConn != nil {
			tlsConn.Close()
		}
	}()

	if err := writeResp(conn, cfg, fmt.Sprintf("OK %s resumed=%d\n", alpn, resumedCode)); err != nil {
		logf("WARN", "connect: failed to send OK to client for %s: %v", target, err)
		return
	}

	if reader.Buffered() > 0 {
		buf := make([]byte, reader.Buffered())
		n, _ := reader.Read(buf)
		if n > 0 {
			logf("DEBUG", "connect: flushing %d buffered bytes to %s", n, target)
			if _, err := tlsConn.Write(buf[:n]); err != nil {
				logf("WARN", "connect: flush to %s failed: %v", target, err)
				return
			}
		}
	}

	// Transfer ownership to pipe() — nil out so defers don't close.
	c, t := conn, tlsConn
	conn, tlsConn = nil, nil
	logf("INFO", "connect: pipe started for %s (alpn=%s active=%d)",
		target, alpn, metrics.ActiveConns.Load())
	pipe(c, t, cfg)
	logf("INFO", "connect: pipe closed for %s (active=%d)",
		target, metrics.ActiveConns.Load()-1)
}

// writeResp writes a response string to the connection with a write
// deadline.  Returns an error if the write fails (e.g. client gone).
func writeResp(conn net.Conn, cfg Config, msg string) error {
	conn.SetWriteDeadline(time.Now().Add(cfg.WriteTimeout))
	_, err := conn.Write([]byte(msg))
	conn.SetWriteDeadline(time.Time{})
	return err
}

// ---------------------------------------------------------------------------
// Bidirectional pipe
// ---------------------------------------------------------------------------

// pipe copies data between client (Python proxy) and target (TLS to
// origin) in both directions concurrently.
//
// Buffers are obtained from a sync.Pool to avoid per-connection heap
// allocation.  Under steady-state load (e.g. 200 concurrent
// connections), the pool recycles buffers and the allocator is never
// hit.  During ramp-up, fresh buffers are allocated and added to the
// pool as connections close.
//
// When either direction encounters an error or EOF:
//  1. It signals the teardown channel
//  2. The main goroutine closes BOTH connections
//  3. This causes the other direction's Read() to unblock with an error
//  4. Both goroutines exit and wg.Wait() returns
//
// The close-both-on-first-error strategy ensures we never leave one
// goroutine hanging indefinitely waiting for data that will never come.
func pipe(client, target net.Conn, cfg Config) {
	teardown := make(chan struct{}, 1)

	var wg sync.WaitGroup
	wg.Add(2)

	cp := func(dst, src net.Conn, label string) {
		defer wg.Done()

		bp := getBuf(cfg.BufferSize)
		defer putBuf(bp)
		buf := *bp

		for {
			// Per-read idle timeout: if no data arrives within
			// IdleTimeout, the connection is considered stale.
			src.SetReadDeadline(time.Now().Add(cfg.IdleTimeout))
			n, err := src.Read(buf)
			if n > 0 {
				metrics.TotalBytes.Add(int64(n))
				// Write deadline prevents a slow/stuck peer from
				// blocking the copy loop indefinitely.
				dst.SetWriteDeadline(time.Now().Add(cfg.PipeWriteTimeout))
				if _, werr := dst.Write(buf[:n]); werr != nil {
					logf("DEBUG", "pipe: write error [%s]: %v", label, werr)
					break
				}
			}
			if err != nil {
				if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
					logf("DEBUG", "pipe: read error [%s]: %v", label, err)
				}
				break
			}
		}
		// Signal teardown (non-blocking — first writer wins).
		select {
		case teardown <- struct{}{}:
		default:
		}
	}

	go cp(target, client, "client>target") // client → target
	go cp(client, target, "target>client") // target → client

	// Wait for the first direction to finish OR a shutdown signal.
	// On shutdown, closing the connections unblocks the cp goroutines'
	// Read calls, allowing them to exit and the drain to complete
	// within the 5s deadline.
	select {
	case <-teardown:
		// Normal path — one direction finished.
	case <-cfg.ShutdownCh:
		// Shutdown requested — break out of the pipe immediately.
		logf("INFO", "shutdown: closing active pipe")
	}

	// Use TCP half-close where available to avoid racing
	// Close() with an in-flight Write().  CloseWrite signals EOF to
	// the peer's Read without aborting an in-flight Write on our side.
	if tc, ok := client.(*net.TCPConn); ok {
		tc.CloseWrite()
	}
	if tc, ok := target.(interface{ CloseWrite() error }); ok {
		tc.CloseWrite()
	}

	// Now fully close both connections.
	client.Close()
	target.Close()

	// Wait for both goroutines to exit.  Because we closed both
	// connections above, any blocked Read/Write will return an error
	// promptly.  The 10-second timeout is a defensive measure against
	// edge cases where Close() doesn't unblock a syscall (observed
	// rarely on some kernels with SO_LINGER).
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		// Clean exit
	case <-time.After(10 * time.Second):
		logf("WARN", "pipe goroutine drain timed out (10s)")
	}
}

// ---------------------------------------------------------------------------
// Stats logging
// ---------------------------------------------------------------------------

// statsLoop periodically logs operational metrics to stderr.
// Respects the provided context for clean shutdown.
// func statsLoop(ctx context.Context, interval time.Duration) {
// 	t := time.NewTicker(interval)
// 	defer t.Stop()
// 	for {
// 		select {
// 		case <-ctx.Done():
// 			return
// 		case <-t.C:
// 			s := metrics.Snapshot()
// 			// FIX #11: Consistent formatting (tabs vs spaces fixed).
// 			log.Printf("[STATS] active=%d total=%d tls=%d tls_err=%d socks=%d bytes=%d gr=%d",
// 				s.ActiveConns, s.TotalConns, s.TLSHandshakes, s.TLSErrors,
// 				s.SOCKSConns, s.TotalBytes, s.Goroutines)
// 		}
// 	}
// }

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

func main() {
	// --- CLI flags ---
	addr := flag.String("listen", "tls-sidecar", "Abstract namespace socket name")
	connectTimeout := flag.Duration("connect-timeout", 30*time.Second, "TCP+SOCKS+TLS timeout")
	idleTimeout := flag.Duration("idle-timeout", 90*time.Second, "Pipe idle timeout")
	bufSize := flag.Int("buffer", 65536, "Copy buffer size in bytes")
	maxConns := flag.Int64("max-conns", 0, "Max concurrent connections (0 = unlimited)")
	// statsInterval := flag.Duration("stats-interval", 60*time.Second, "Stats log interval (0 = disabled)")
	insecure := flag.Bool("insecure", false, "Skip TLS certificate verification (development only)")
	flag.Parse()
	log.SetFlags(0)

	// Shutdown channel — closed when SIGTERM/SIGINT is received.
	// Passed to pipe() via Config so active sessions can be interrupted.
	shutdownCh := make(chan struct{})

	var wg sync.WaitGroup

	cfg := Config{
		ListenAddr:       *addr,
		ReadTimeout:      5 * time.Second,
		WriteTimeout:     5 * time.Second,
		ConnectTimeout:   *connectTimeout,
		IdleTimeout:      *idleTimeout,
		BufferSize:       *bufSize,
		MaxConns:         *maxConns,
		Insecure:         *insecure,
		ShutdownCh:       shutdownCh,
		PipeWriteTimeout: 10 * time.Second,
	}

	if cfg.Insecure {
		logf("WARN", "*** TLS CERTIFICATE VERIFICATION DISABLED (--insecure) ***")
	}

	sockName := "\x00" + cfg.ListenAddr
	ln, err := net.Listen("unix", sockName)
	if err != nil {
		fmt.Printf("ERROR %v\n", err)
		os.Stdout.Sync()
		os.Exit(1)
	}

	// Go's UnixAddr.String() returns @name for abstract sockets
	boundAddr := ln.Addr().String()
	fmt.Printf("READY %s\n", boundAddr)
	os.Stdout.Sync()

	logf("INFO", "TLS sidecar on %s (abstract UDS, captured browser ClientHello, utls)", boundAddr)

	// --- Graceful shutdown on SIGTERM/SIGINT ---
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		logf("INFO", "Shutting down...")
		close(shutdownCh) // interrupt active pipe sessions (FIX #9)
		ln.Close()        // causes Accept() to return an error
	}()

	// --- Background stats logging ---
	// if *statsInterval > 0 {
	// 	go statsLoop(ctx, *statsInterval)
	// }

	var connSem chan struct{}
	if cfg.MaxConns > 0 {
		connSem = make(chan struct{}, cfg.MaxConns)
	}

	// --- Accept loop ---
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break // shutdown signal received
			}
			logf("ERROR", "accept: %v", err)
			continue
		}

		if connSem != nil {
			// Non-blocking acquire: reject immediately if at capacity.
			select {
			case connSem <- struct{}{}:
				// Acquired — will be released when handleConn returns.
			default:
				logf("WARN", "accept: max connections (%d) reached, rejecting %s",
					cfg.MaxConns, conn.RemoteAddr())
				writeResp(conn, cfg, "ERR max connections reached\n")
				conn.Close()
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-connSem }() // release semaphore slot
				handleConn(conn, cfg)
			}()
		} else {
			wg.Add(1)
			go func() {
				defer wg.Done()
				handleConn(conn, cfg)
			}()
		}
	}

	// --- Drain active connections ---
	logf("INFO", "Draining %d active connections...", metrics.ActiveConns.Load())
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		logf("INFO", "Clean shutdown")
	case <-time.After(5 * time.Second):
		logf("WARN", "Force exit with %d active connections", metrics.ActiveConns.Load())
	}
}
