// Package protocol defines Ocliv's versioned length-prefixed stream framing.
//
// Every yamux stream carries exactly one proxied request/response exchange.
// Frames: 1-byte type + 4-byte big-endian length + payload.
// Metadata frames (JSON) are capped at 32 KiB; data chunks at 64 KiB.
// Lengths are validated BEFORE allocation (E03). Unknown mandatory types
// are rejected; additive negotiation must precede any new type.
package protocol

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/B-A-M-N/ocliv/internal/apperr"
)

// Version negotiation.
const (
	Version      = "ocliv/1"
	MinVersion   = "ocliv/1"
	MaxVersion   = "ocliv/1"
	MetaCap      = 32 * 1024
	DataCap      = 64 * 1024
	MaxBodyBytes = 64 << 20 // 64 MiB fixed build-time cap, enforced as a running total

	// CapabilityPersistentNamedLeases is advertised in /v1/agent/challenge
	// when the relay supports Schema V18 persistent named HTTP leases.
	CapabilityPersistentNamedLeases = "persistent_named_leases_v1"

	// CapabilityMgmtBodySignatureV2 is advertised in /v1/agent/challenge when
	// the relay verifies body-bound ocliv-mgmt-v2 management signatures (P0-1).
	CapabilityMgmtBodySignatureV2 = "mgmt_body_sig_v2"

	// CapabilityHTTPSubdomainIngress is advertised when the relay serves
	// per-publisher HTTP tunnel hostnames via wildcard subdomain routing.
	CapabilityHTTPSubdomainIngress = "http_subdomain_ingress_v1"

	// CapabilityMCPPathIngress is advertised when the relay has a configured
	// mcpHost and can serve /r/<route-id>/mcp path-based MCP routes.
	CapabilityMCPPathIngress = "mcp_path_ingress_v1"

	// CapabilityEscapedPathV1 is advertised when the endpoint preserves
	// raw escaped request paths (such as %2F) across the tunnel.
	CapabilityEscapedPathV1 = "escaped_path_v1"

	// CapabilityMultiValueHeadersV1 is advertised when the endpoint preserves
	// ordered multi-value HTTP headers and trailers via HeaderFields.
	CapabilityMultiValueHeadersV1 = "multi_value_headers_v1"

	// CapabilityTrailersV1 is advertised when the endpoint supports declared
	// HTTP response trailers via ResponseHead.DeclaredTrailers and EndFrame.TrailerFields.
	CapabilityTrailersV1 = "trailers_v1"

	// CapabilityRequestTrailersV1 is advertised when the endpoint supports
	// streaming HTTP request trailers via RequestHead.DeclaredTrailers and
	// FRequestEnd EndFrame.TrailerFields (OCL-R14-007).
	CapabilityRequestTrailersV1 = "request_trailers_v1"
)

// SessionID returns the canonical deterministic session identity for a lease
// attachment generation (OCL-R21-003). Both relay attachment/inventory
// producers and publisher correlation consumers use this single authority.
func SessionID(leaseID string, generation uint64) string {
	leaseID = strings.TrimSpace(leaseID)
	if leaseID == "" || generation == 0 {
		return ""
	}
	return fmt.Sprintf("sess-%s-g%d", leaseID, generation)
}

// ParseRevision parses a protocol string of the form "ocliv/<N>" into its
// positive numeric revision N, avoiding lexical comparison bugs (e.g. ocliv/10 < ocliv/2).
func ParseRevision(v string) (int, error) {
	if !strings.HasPrefix(v, "ocliv/") {
		return 0, fmt.Errorf("invalid protocol version %q", v)
	}
	raw := strings.TrimPrefix(v, "ocliv/")
	if raw == "" || strings.HasPrefix(raw, "0") {
		return 0, fmt.Errorf("invalid protocol revision in %q", v)
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid protocol revision in %q", v)
	}
	return n, nil
}

// VersionInRange checks numerically whether v falls within [minV, maxV].
func VersionInRange(v, minV, maxV string) bool {
	nv, err := ParseRevision(v)
	if err != nil {
		return false
	}
	nmin, err := ParseRevision(minV)
	if err != nil {
		return false
	}
	nmax, err := ParseRevision(maxV)
	if err != nil {
		return false
	}
	return nv >= nmin && nv <= nmax
}

// Frame types.
const (
	FRequestHead   = 0x01
	FRequestData   = 0x02
	FRequestEnd    = 0x03
	FResponseHead  = 0x04
	FResponseData  = 0x05
	FResponseEnd   = 0x06
	FAbort         = 0x07
	FUpgradeAccept = 0x08
	FUpgradeBytes  = 0x09
	FClose         = 0x0A
)

// Websocket close codes the relay uses when it denies an agent attach.
// Both ends read these constants, so the wire contract lives in one place.
//
// The classes are what the agent acts on:
//   - CloseCodeAttachDenied: terminal credential denial (revoked or
//     unknown identity). A retry can never fix it.
//   - CloseCodeAttachConflict: an allocation race. Retryable with backoff.
//   - CloseCodeAttachExpired: the lease expired under this identity.
//     One stale-record drop plus one reconnect is permitted.
//   - CloseCodeAttachOwnership: the requested name is held by ANOTHER
//     agent key (or another tenant). Terminal: a retry can never win a
//     name the publisher does not own, so the agent stops and says so
//     instead of looping forever.
const (
	CloseCodeAttachDenied    = 4401
	CloseCodeAttachConflict  = 4409
	CloseCodeAttachExpired   = 4410
	CloseCodeAttachQuota     = 4429
	CloseCodeAttachOwnership = 4413
)

// HeaderField preserves one ordered HTTP header or trailer field value without
// lossy comma/newline collapsing (OCL-TRANSPORT-002).
type HeaderField struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// RequestHead is sent relay -> agent before any stream data (C01: auth and
// route validation happen before this frame is ever written).
type RequestHead struct {
	Type             string            `json:"type"` // "request_head"
	Proto            string            `json:"proto"`
	RequestID        string            `json:"request_id"`
	LeaseID          string            `json:"lease_id"`
	Generation       uint64            `json:"generation"`
	Method           string            `json:"method"`
	Path             string            `json:"path"`
	RawPath          string            `json:"raw_path,omitempty"`
	RawQuery         string            `json:"raw_query"`
	Headers          map[string]string `json:"headers"`
	HeaderFields     []HeaderField     `json:"header_fields,omitempty"`
	DeclaredTrailers []string          `json:"declared_trailers,omitempty"`
	RemoteIP         string            `json:"remote_ip"`
	PubOrigin        string            `json:"pub_origin"`
	BodyKnown        bool              `json:"body_known"`
	BodyLen          int64             `json:"body_len"`
	UpgradeWS        bool              `json:"upgrade_ws"`
	VerifiedSubject  string            `json:"verified_subject,omitempty"`
	VerifiedRoute    string            `json:"verified_route,omitempty"`
	VerifiedScopes   []string          `json:"verified_scopes,omitempty"`
}

// ResponseHead is sent agent -> relay.
type ResponseHead struct {
	Type             string            `json:"type"` // "response_head"
	Proto            string            `json:"proto"`
	RequestID        string            `json:"request_id"`
	Status           int               `json:"status"`
	Headers          map[string]string `json:"headers"`
	HeaderFields     []HeaderField     `json:"header_fields,omitempty"`
	DeclaredTrailers []string          `json:"declared_trailers,omitempty"`
	BodyKnown        bool              `json:"body_known"`
	BodyLen          int64             `json:"body_len"`
	UpgradeOK        bool              `json:"upgrade_ok"`
	AcceptValue      string            `json:"accept_value,omitempty"`
}

// Abort carries a typed cancellation reason both directions (E06).
type Abort struct {
	Type   string `json:"type"` // "abort"
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

// EndFrame terminates a body stream carrying trailers (correct trailer
// semantics) or empty trailers when the application sent none.
type EndFrame struct {
	Type           string            `json:"type"` // "request_end" | "response_end"
	Trailers       map[string]string `json:"trailers,omitempty"`
	TrailerFields  []HeaderField     `json:"trailer_fields,omitempty"`
	RequestIgnored bool              `json:"request_ignored,omitempty"`
}

// UpgradeAccept confirms the local 101 with its accept value.
type UpgradeAccept struct {
	Type    string            `json:"type"` // "upgrade_accept"
	Accept  string            `json:"accept"`
	Headers map[string]string `json:"headers,omitempty"` // e.g. subprotocol
}

// WriteFrame validates length before allocation and writes one frame.
func WriteFrame(w io.Writer, ftype byte, payload []byte) error {
	cap := DataCap
	if isMeta(ftype) {
		cap = MetaCap
	}
	if len(payload) > cap {
		return apperr.E(apperr.CodeSizeLimit,
			fmt.Sprintf("frame type 0x%02x payload %d exceeds cap %d", ftype, len(payload), cap), nil)
	}
	var hdr [5]byte
	hdr[0] = ftype
	binary.BigEndian.PutUint32(hdr[1:], uint32(len(payload)))
	// Connections may short-write under backpressure: loop until the
	// whole frame is out, or the first hard error (P1-10).
	if err := WriteFull(w, hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if err := WriteFull(w, payload); err != nil {
			return err
		}
	}
	return nil
}

// WriteFull writes all of p to w, retrying short writes. Connections
// may short-write under backpressure; a single Write is not enough.
func WriteFull(w io.Writer, p []byte) error {
	for len(p) > 0 {
		n, err := w.Write(p)
		if err != nil {
			return err
		}
		// A Writer must return a non-zero n or a non-nil err, but
		// defend anyway: no progress without an error is a stuck
		// writer, not a complete one.
		if n <= 0 {
			return io.ErrShortWrite
		}
		p = p[n:]
	}
	return nil
}

// ReadFrame validates the declared length before allocating (E03).
func ReadFrame(r io.Reader) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	ftype := hdr[0]
	if !knownType(ftype) {
		return 0, nil, apperr.E(apperr.CodeProtocol,
			fmt.Sprintf("unknown frame type 0x%02x rejected", ftype), nil)
	}
	n := binary.BigEndian.Uint32(hdr[1:])
	cap := uint32(DataCap)
	if isMeta(ftype) {
		cap = MetaCap
	}
	if n > cap {
		return 0, nil, apperr.E(apperr.CodeSizeLimit,
			fmt.Sprintf("frame type 0x%02x declares %d bytes, cap %d: rejected before allocation", ftype, n, cap), nil)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return ftype, payload, nil
}

func isMeta(ftype byte) bool {
	switch ftype {
	case FRequestHead, FResponseHead, FAbort, FUpgradeAccept, FClose:
		return true
	}
	return false
}

func knownType(ftype byte) bool {
	switch ftype {
	case FRequestHead, FRequestData, FRequestEnd,
		FResponseHead, FResponseData, FResponseEnd,
		FAbort, FUpgradeAccept, FUpgradeBytes, FClose:
		return true
	}
	return false
}

// MarshalJSON is a helper that enforces the metadata cap.
func MarshalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	if len(raw) > MetaCap {
		return nil, apperr.E(apperr.CodeSizeLimit, "metadata frame exceeds 32 KiB", nil)
	}
	return raw, nil
}
