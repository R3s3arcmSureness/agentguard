package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"agentguard/internal/config"
	"agentguard/internal/core"
	"agentguard/internal/discovery"
	"agentguard/internal/llm"
	"agentguard/internal/pipeline"
)

// Proxy is the local interception proxy.
type Proxy struct {
	cfg       *config.Config
	pipe      *pipeline.Pipeline
	reg       *discovery.Registry
	ca        *CA
	transport *http.Transport
	attrib    *attribCache
	maxBody   int64
}

// connectIdleTimeout bounds how long a MITM tunnel waits for the next client
// request before the goroutine is released, preventing leaks from half-open
// or idle clients.
const connectIdleTimeout = 90 * time.Second

// New builds a Proxy.
func New(cfg *config.Config, pipe *pipeline.Pipeline, reg *discovery.Registry, ca *CA) *Proxy {
	maxBody := cfg.MaxInspectBytes
	if maxBody <= 0 {
		maxBody = 10 << 20
	}
	return &Proxy{
		cfg:     cfg,
		pipe:    pipe,
		reg:     reg,
		ca:      ca,
		attrib:  newAttribCache(3 * time.Second),
		maxBody: maxBody,
		transport: &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second,
			// Bound the wait for response *headers* only — the body may be a
			// long-lived SSE stream, so we deliberately do not cap total time.
			ResponseHeaderTimeout: 60 * time.Second,
			IdleConnTimeout:       90 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   8,
			ForceAttemptHTTP2:     false,
		},
	}
}

// ServeHTTP dispatches CONNECT (HTTPS MITM) vs plain forward-proxy requests.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handlePlain(w, r)
}

// handlePlain inspects and forwards a plain-HTTP forward-proxy request.
func (p *Proxy) handlePlain(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)
	origLen := r.ContentLength

	// Buffer the request body only if it is small enough and a text-like type;
	// otherwise stream it through untouched to bound memory. Do not close the
	// body here: the underlying server closes it, and for oversized passthrough
	// the unread remainder must remain readable until RoundTrip consumes it.
	buf, rest, inspect, err := bufferForInspection(r.Body, p.maxBody)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	inspect = inspect && p.inspectableRequestCT(r.Header)

	var reqIn *core.Interaction
	var reqBody io.Reader
	var contentLen int64
	if inspect {
		var (
			body   []byte
			block  bool
			reason string
		)
		reqIn, body, block, reason = p.applyRequestVerdict(r.RemoteAddr, host, r.Header.Get("Content-Type"), buf)
		if block {
			http.Error(w, "AgentGuard: blocked ("+reason+")", http.StatusForbidden)
			return
		}
		reqBody = bytes.NewReader(body)
		contentLen = int64(len(body))
	} else {
		// Passthrough: bytes are unchanged, so the original Content-Length (if
		// any) still holds.
		reqBody = passthroughBody(buf, rest)
		contentLen = origLen
	}

	outReq, err := http.NewRequest(r.Method, r.URL.String(), reqBody)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	copyHeaders(outReq.Header, r.Header)
	// Strip hop-by-hop / proxy-only headers before forwarding.
	outReq.Header.Del("Proxy-Authorization")
	// The original Content-Length may be stale after redaction; drop it and let
	// the transport use outReq.ContentLength.
	outReq.Header.Del("Content-Length")
	outReq.ContentLength = contentLen
	if inspect {
		// Force identity encoding so we can inspect the response body.
		outReq.Header.Del("Accept-Encoding")
	}
	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Stream through SSE, binary, or oversized responses without buffering.
	if !p.inspectableResponse(resp, inspect) {
		copyHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		_, _ = copyWithFlush(w, resp.Body)
		return
	}

	rbuf, rrest, rinspect, err := bufferForInspection(resp.Body, p.maxBody)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if !rinspect {
		copyHeaders(w.Header(), resp.Header)
		w.WriteHeader(resp.StatusCode)
		_, _ = copyWithFlush(w, passthroughBody(rbuf, rrest))
		return
	}

	rbody, block, reason := p.inspectResponseBody(reqIn, rbuf)
	if block {
		http.Error(w, "AgentGuard: response blocked ("+reason+")", http.StatusForbidden)
		return
	}
	resp.Header.Del("Content-Length")
	copyHeaders(w.Header(), resp.Header)
	w.Header().Set("Content-Length", strconv.Itoa(len(rbody)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(rbody)
}

// errBlocked signals that a request or response inside a CONNECT tunnel was
// blocked and the tunnel should be closed.
var errBlocked = errors.New("request blocked")

// handleConnect terminates TLS locally (MITM), inspects each request over the
// tunnel, then re-originates to the upstream host over TLS.
func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}

	leaf, err := p.ca.LeafFor(host)
	if err != nil {
		log.Printf("agentguard: leaf cert for %s: %v", host, err)
		return
	}
	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*leaf},
		MinVersion:   tls.VersionTLS12,
	})
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	remoteAddr := r.RemoteAddr
	br := bufio.NewReader(tlsConn)
	for {
		// Bound the idle wait for the next request so half-open/idle tunnels do
		// not leak this goroutine. Cleared once a request arrives so slow
		// upstreams or long processing are not killed mid-flight.
		_ = tlsConn.SetReadDeadline(time.Now().Add(connectIdleTimeout))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		_ = tlsConn.SetReadDeadline(time.Time{})

		if err := p.handleConnectRequest(tlsConn, remoteAddr, host, req); err != nil {
			return
		}
	}
}

// handleConnectRequest handles one request inside a CONNECT tunnel. Each call
// gets its own defers so response bodies are reliably closed per request.
func (p *Proxy) handleConnectRequest(tlsConn net.Conn, remoteAddr, host string, req *http.Request) error {
	defer req.Body.Close()

	buf, rest, inspect, err := bufferForInspection(req.Body, p.maxBody)
	if err != nil {
		writeRaw(tlsConn, http.StatusBadGateway, err.Error())
		return err
	}
	inspect = inspect && p.inspectableRequestCT(req.Header)

	var reqIn *core.Interaction
	origLen := req.ContentLength
	contentType := req.Header.Get("Content-Type")
	req.URL.Scheme = "https"
	req.URL.Host = req.Host
	req.RequestURI = ""
	req.Header.Del("Content-Length")
	req.Header.Del("Proxy-Authorization")

	if inspect {
		var body []byte
		var block bool
		var reason string
		reqIn, body, block, reason = p.applyRequestVerdict(remoteAddr, host, contentType, buf)
		if block {
			writeRaw(tlsConn, http.StatusForbidden, "AgentGuard: blocked ("+reason+")")
			return errBlocked
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		req.Header.Del("Accept-Encoding")
	} else {
		// Passthrough: bytes unchanged, keep the original Content-Length.
		req.Body = io.NopCloser(passthroughBody(buf, rest))
		req.ContentLength = origLen
	}

	resp, err := p.transport.RoundTrip(req)
	if err != nil {
		writeRaw(tlsConn, http.StatusBadGateway, err.Error())
		return err
	}
	defer resp.Body.Close()

	if !p.inspectableResponse(resp, inspect) {
		return resp.Write(tlsConn)
	}

	rbuf, rrest, rinspect, err := bufferForInspection(resp.Body, p.maxBody)
	if err != nil {
		writeRaw(tlsConn, http.StatusBadGateway, err.Error())
		return err
	}
	if !rinspect {
		origBody := resp.Body
		resp.Body = io.NopCloser(passthroughBody(rbuf, rrest))
		defer origBody.Close()
		return resp.Write(tlsConn)
	}

	rbody, block, reason := p.inspectResponseBody(reqIn, rbuf)
	resp.Body.Close()
	if block {
		writeRaw(tlsConn, http.StatusForbidden, "AgentGuard: response blocked ("+reason+")")
		return errBlocked
	}
	resp.Body = io.NopCloser(bytes.NewReader(rbody))
	resp.ContentLength = int64(len(rbody))
	resp.Header.Set("Content-Length", strconv.Itoa(len(rbody)))
	resp.TransferEncoding = nil
	return resp.Write(tlsConn)
}

// applyRequestVerdict runs request-direction inspection over an already-buffered
// request body and returns the resulting interaction, the (possibly redacted)
// body to forward, and whether the request must be blocked. Buffering and how a
// block is surfaced to the client are left to the caller, whose transport
// (plain ResponseWriter vs. hijacked TLS conn) differs.
func (p *Proxy) applyRequestVerdict(remoteAddr, host, contentType string, buf []byte) (reqIn *core.Interaction, body []byte, block bool, reason string) {
	reqIn = p.newInteraction(remoteAddr, host, "request", buf, contentType)
	verdict := p.pipe.Process(reqIn)
	switch verdict.Action {
	case core.ActionBlock:
		return reqIn, nil, true, verdict.Reason
	case core.ActionRedact:
		return reqIn, verdict.Redacted, false, ""
	}
	return reqIn, buf, false, ""
}

// inspectableResponse reports whether resp's body should be buffered for
// content inspection. It should not be when the request was not inspected, the
// body is an SSE stream, or the Content-Type is non-text (e.g. a binary
// download) — those are streamed straight through to bound memory.
func (p *Proxy) inspectableResponse(resp *http.Response, inspect bool) bool {
	return inspect && !isStreaming(resp) && inspectableCT(resp.Header)
}

// inspectResponseBody runs response-direction guardrails and tool-call
// authorization over an already-buffered response body, returning the
// (possibly redacted) body plus whether the response must be blocked.
func (p *Proxy) inspectResponseBody(reqIn *core.Interaction, body []byte) (out []byte, block bool, reason string) {
	respIn := &core.Interaction{
		Time:      time.Now(),
		Process:   reqIn.Process,
		Direction: "response",
		Endpoint:  reqIn.Endpoint,
		Provider:  reqIn.Provider,
		Body:      body,
	}

	// Tool-call authorization (agent about to invoke a tool).
	if tools := llm.ToolCalls(body); len(tools) > 0 {
		if ok, why := p.pipe.CheckTools(respIn, tools); !ok {
			return body, true, why
		}
	}

	// Sandbox gate: refuse command-execution tool calls whose command falls
	// outside the sandbox allowlist before the Agent is authorized to run it.
	if cmds := llm.ToolCommands(body); len(cmds) > 0 {
		if ok, why := p.pipe.CheckToolCommands(respIn, cmds); !ok {
			return body, true, why
		}
	}

	// Content guardrails on the response payload.
	v := p.pipe.ProcessResponse(respIn)
	switch v.Action {
	case core.ActionBlock:
		return body, true, v.Reason
	case core.ActionRedact:
		body = v.Redacted
	}

	// Restore vault tokens so the trusted Agent receives the real values that
	// were tokenized on the outbound request.
	return p.pipe.RestoreResponse(body), false, ""
}

// newInteraction assembles a core.Interaction, resolving provider + process.
// contentType, when non-empty, is stashed in Meta so downstream guardrails can
// detect multipart/form-data uploads for file inspection.
func (p *Proxy) newInteraction(remoteAddr, host, direction string, body []byte, contentType string) *core.Interaction {
	in := &core.Interaction{
		Time:      time.Now(),
		Process:   p.attribute(remoteAddr),
		Direction: direction,
		Endpoint:  host,
		Provider:  p.resolveProvider(host),
		Body:      body,
	}
	if contentType != "" {
		in.Meta = map[string]string{"Content-Type": contentType}
	}
	return in
}

func (p *Proxy) resolveProvider(host string) string {
	// host is always port-stripped (see hostOnly); provider keys may carry a
	// port (e.g. "127.0.0.1:11434"), so strip it before comparing. Match an
	// exact host or a dot-delimited parent domain, never a bare suffix (which
	// would let "notopenai.com" match "openai.com").
	for suffix, label := range p.cfg.Providers {
		s := hostOnly(suffix)
		if host == s || strings.HasSuffix(host, "."+s) {
			return label
		}
	}
	return "unknown"
}

// attribute best-effort maps a client connection to a managed process via the
// OS connection table + process ancestry. Returns nil when unavailable.
func (p *Proxy) attribute(remoteAddr string) *core.ManagedProcess {
	_, port, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return nil
	}
	pid, ok := p.attrib.lookup(port)
	if !ok {
		return nil
	}
	return p.reg.Resolve(pid)
}

// isStreaming reports whether a response is a server-sent-event style stream
// that must be passed through unbuffered.
func isStreaming(resp *http.Response) bool {
	if resp == nil || resp.Body == nil {
		return false
	}
	ct := resp.Header.Get("Content-Type")
	return strings.Contains(strings.ToLower(ct), "text/event-stream")
}

// bufferForInspection reads up to max bytes from body. If the stream is no
// longer than max, it returns the buffered bytes with inspect=true. If it
// exceeds max, it returns inspect=false and a reader that replays what was
// already read followed by the unread remainder, so the caller can stream the
// whole payload through untouched without holding it all in memory.
func bufferForInspection(body io.Reader, max int64) (buf []byte, rest io.Reader, inspect bool, err error) {
	if body == nil {
		return nil, nil, true, nil
	}
	// Avoid integer overflow when max is already the largest int64.
	limit := max
	if limit < math.MaxInt64 {
		limit++
	}
	buf, err = io.ReadAll(io.LimitReader(body, limit))
	if err != nil {
		return nil, nil, false, err
	}
	if int64(len(buf)) > max {
		return buf, body, false, nil
	}
	return buf, nil, true, nil
}

// passthroughBody reconstructs the full unread stream from a partial buffer and
// the remaining reader, for streaming a payload through without modification.
func passthroughBody(buf []byte, rest io.Reader) io.Reader {
	if rest == nil {
		return bytes.NewReader(buf)
	}
	return io.MultiReader(bytes.NewReader(buf), rest)
}

// copyWithFlush copies r to w in chunks, flushing after each chunk when w is
// an http.Flusher. This keeps server-sent-event streams responsive instead of
// letting the ResponseWriter buffer them indefinitely.
func copyWithFlush(w io.Writer, r io.Reader) (int64, error) {
	var written int64
	buf := make([]byte, 4096)
	flusher, canFlush := w.(http.Flusher)
	for {
		nr, rerr := r.Read(buf)
		if nr > 0 {
			nw, werr := w.Write(buf[:nr])
			written += int64(nw)
			if werr != nil {
				return written, werr
			}
			if canFlush {
				flusher.Flush()
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return written, nil
			}
			return written, rerr
		}
	}
}

// inspectableCT reports whether a body with these headers is text-like enough
// to be worth buffering for content inspection. Binary payloads (downloads,
// images, archives) are streamed straight through to bound memory. An empty or
// absent Content-Type is treated as inspectable (typically small JSON/text).
func inspectableCT(h http.Header) bool {
	ct := strings.ToLower(strings.TrimSpace(h.Get("Content-Type")))
	if ct == "" {
		return true
	}
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	switch {
	case strings.Contains(ct, "json"),
		strings.HasPrefix(ct, "text/"),
		strings.Contains(ct, "event-stream"),
		strings.Contains(ct, "x-www-form-urlencoded"),
		strings.Contains(ct, "x-ndjson"),
		strings.Contains(ct, "xml"):
		return true
	}
	return false
}

// inspectableRequestCT extends inspectableCT for the request direction. When
// file/image scanning is enabled it also buffers file-upload bodies —
// multipart/form-data, raw images, and application/octet-stream — so the file
// guardrail can OCR/convert and scan them. (Base64-in-JSON attachments are
// already covered because JSON bodies are inspectable.) Bodies larger than
// maxBody still stream through unbuffered, bounding memory.
func (p *Proxy) inspectableRequestCT(h http.Header) bool {
	if inspectableCT(h) {
		return true
	}
	if !p.cfg.Guardrails.Enabled || !p.cfg.Guardrails.ScanFiles {
		return false
	}
	ct := strings.ToLower(strings.TrimSpace(h.Get("Content-Type")))
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = strings.TrimSpace(ct[:i])
	}
	switch {
	case strings.HasPrefix(ct, "multipart/form-data"),
		strings.HasPrefix(ct, "image/"),
		strings.Contains(ct, "octet-stream"):
		return true
	}
	return false
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

func copyHeaders(dst, src http.Header) {
	for k, vs := range src {
		if strings.EqualFold(k, "Proxy-Connection") {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

func writeRaw(conn net.Conn, status int, msg string) {
	resp := &http.Response{
		StatusCode: status,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(msg)),
	}
	resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
	_ = resp.Write(conn)
}
