// Package registry contains the same deterministic authorization/state logic used
// by the DockerGo adapter and the offline test backend. It never calls a network.
package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"regexp"
	"strings"
)

type KV interface {
	Get(string, string) ([]byte, error)
	Put(string, string, []byte) error
}
type Context struct {
	Subject   string
	TxID      string
	Timestamp string
}
type Registry struct{ KV KV }
type RuleSet struct {
	ID           string `json:"id"`
	Version      string `json:"version"`
	Digest       string `json:"rule_digest"`
	EngineDigest string `json:"engine_digest"`
	Active       bool   `json:"active"`
	Publisher    string `json:"publisher"`
	TxID         string `json:"tx_id"`
	Timestamp    string `json:"tx_timestamp"`
}
type Anchor struct {
	ReportID       string `json:"report_id"`
	ReportHash     string `json:"report_hash"`
	SourceDigest   string `json:"source_digest"`
	RulesetID      string `json:"ruleset_id"`
	RulesetVersion string `json:"ruleset_version"`
	RuleDigest     string `json:"rule_digest"`
	Schema         string `json:"schema_version"`
	AnalysisStatus string `json:"analysis_status"`
	Parent         string `json:"parent_report_id,omitempty"`
	Supersedes     string `json:"supersedes_report_id,omitempty"`
	Publisher      string `json:"publisher"`
	TxID           string `json:"tx_id"`
	Timestamp      string `json:"tx_timestamp"`
}
type Publisher struct {
	Subject string `json:"subject"`
	Enabled bool   `json:"enabled"`
	TxID    string `json:"tx_id"`
}
type Request struct {
	ID           string  `json:"id,omitempty"`
	Version      string  `json:"version,omitempty"`
	Digest       string  `json:"rule_digest,omitempty"`
	EngineDigest string  `json:"engine_digest,omitempty"`
	Active       bool    `json:"active,omitempty"`
	Subject      string  `json:"subject,omitempty"`
	Enabled      bool    `json:"enabled,omitempty"`
	Anchor       *Anchor `json:"anchor,omitempty"`
}

var label = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,32}$`)

func Hash(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func hexLen(s string, n int) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == n && len(s) == 2*n && s == strings.ToLower(s)
}
func RuleKey(id, version string) string { return Hash([]byte(id + "\x00" + version)) }
func Subject(org, pk string) (string, error) {
	if org == "" || len(org) > 128 || len(pk) > 8192 {
		return "", fmt.Errorf("IDENTITY_INVALID")
	}
	// ChainMaker >=2.3 uses the authenticated member SKI, despite GetSenderPk's name.
	// Keep this namespace separate from the legacy PEM/DER identity encoding.
	if hexLen(pk, 32) {
		uid, _ := hex.DecodeString(pk)
		return Hash(append([]byte(org+"\x00ski\x00"), uid...)), nil
	}
	block, rest := pem.Decode([]byte(pk))
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return "", fmt.Errorf("PUBLIC_KEY_PEM_OR_SKI_REQUIRED")
	}
	return Hash(append([]byte(org+"\x00"), block.Bytes...)), nil
}
func Decode(b []byte, v interface{}) error {
	if len(b) > 8192 {
		return fmt.Errorf("PAYLOAD_LIMIT")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("INVALID_JSON")
	}
	var extra interface{}
	if d.Decode(&extra) != io.EOF {
		return fmt.Errorf("INVALID_JSON")
	}
	return nil
}
func (r Registry) read(ns, key string, v interface{}) error {
	b, e := r.KV.Get(ns, key)
	if e != nil {
		return e
	}
	if len(b) == 0 {
		return fmt.Errorf("NOT_FOUND")
	}
	return json.Unmarshal(b, v)
}
func (r Registry) write(ns, key string, v interface{}) ([]byte, error) {
	b, e := json.Marshal(v)
	if e != nil {
		return nil, e
	}
	if e = r.KV.Put(ns, key, b); e != nil {
		return nil, e
	}
	return b, nil
}
func (r Registry) admin(ctx Context) error {
	var admin string
	if e := r.read("config", "admin", &admin); e != nil {
		return e
	}
	if ctx.Subject != admin {
		return fmt.Errorf("FORBIDDEN")
	}
	return nil
}
func (r Registry) Init(ctx Context) ([]byte, error) {
	if !hexLen(ctx.Subject, 32) {
		return nil, fmt.Errorf("IDENTITY_INVALID")
	}
	b, e := r.KV.Get("config", "admin")
	if e != nil {
		return nil, e
	}
	if len(b) > 0 {
		return nil, fmt.Errorf("ALREADY_INITIALIZED")
	}
	return r.write("config", "admin", ctx.Subject)
}
func (r Registry) Handle(ctx Context, method string, payload []byte) ([]byte, error) {
	switch method {
	case "setDisclosureMaintainer", "registerDisclosure", "advanceDisclosure", "getDisclosure":
		return r.handleDisclosure(ctx, method, payload)
	}
	var q Request
	if err := Decode(payload, &q); err != nil {
		return nil, err
	}
	if method == "getReport" {
		if !hexLen(q.ID, 16) {
			return nil, fmt.Errorf("INVALID_ID")
		}
		var a Anchor
		if e := r.read("report", q.ID, &a); e != nil {
			return nil, e
		}
		return json.Marshal(a)
	}
	if method == "getRuleSet" {
		if !label.MatchString(q.ID) || !label.MatchString(q.Version) {
			return nil, fmt.Errorf("INVALID_RULESET")
		}
		var rs RuleSet
		if e := r.read("ruleset", RuleKey(q.ID, q.Version), &rs); e != nil {
			return nil, e
		}
		return json.Marshal(rs)
	}
	if method == "getPublisher" {
		if !hexLen(q.Subject, 32) {
			return nil, fmt.Errorf("IDENTITY_INVALID")
		}
		var p Publisher
		if e := r.read("publisher", q.Subject, &p); e != nil {
			return nil, e
		}
		return json.Marshal(p)
	}
	if !validWriteContext(ctx) {
		return nil, fmt.Errorf("CONTEXT_INVALID")
	}
	switch method {
	case "setPublisher":
		if e := r.admin(ctx); e != nil {
			return nil, e
		}
		if !hexLen(q.Subject, 32) {
			return nil, fmt.Errorf("IDENTITY_INVALID")
		}
		return r.write("publisher", q.Subject, Publisher{q.Subject, q.Enabled, ctx.TxID})
	case "registerRuleSet":
		if e := r.admin(ctx); e != nil {
			return nil, e
		}
		if !label.MatchString(q.ID) || !label.MatchString(q.Version) || !hexLen(q.Digest, 32) || !hexLen(q.EngineDigest, 32) {
			return nil, fmt.Errorf("INVALID_RULESET")
		}
		key := RuleKey(q.ID, q.Version)
		b, e := r.KV.Get("ruleset", key)
		if e != nil {
			return nil, e
		}
		if len(b) > 0 {
			var old RuleSet
			if json.Unmarshal(b, &old) != nil {
				return nil, fmt.Errorf("CORRUPT_STATE")
			}
			if old.Digest != q.Digest || old.EngineDigest != q.EngineDigest {
				return nil, fmt.Errorf("CONFLICT")
			}
			return b, nil
		}
		return r.write("ruleset", key, RuleSet{q.ID, q.Version, q.Digest, q.EngineDigest, true, ctx.Subject, ctx.TxID, ctx.Timestamp})
	case "setRuleSetStatus":
		if e := r.admin(ctx); e != nil {
			return nil, e
		}
		if !label.MatchString(q.ID) || !label.MatchString(q.Version) {
			return nil, fmt.Errorf("INVALID_RULESET")
		}
		key := RuleKey(q.ID, q.Version)
		var rs RuleSet
		if e := r.read("ruleset", key, &rs); e != nil {
			return nil, e
		}
		rs.Active = q.Active
		rs.TxID = ctx.TxID
		rs.Timestamp = ctx.Timestamp
		return r.write("ruleset", key, rs)
	case "anchorReport":
		return r.anchor(ctx, q.Anchor)
	default:
		return nil, fmt.Errorf("UNKNOWN_METHOD")
	}
}

func validWriteContext(ctx Context) bool {
	return hexLen(ctx.Subject, 32) && ctx.TxID != "" && len(ctx.TxID) <= 128 && ctx.Timestamp != "" && len(ctx.Timestamp) <= 64
}
func (r Registry) anchor(ctx Context, a *Anchor) ([]byte, error) {
	if a == nil {
		return nil, fmt.Errorf("ANCHOR_REQUIRED")
	}
	var p Publisher
	if e := r.read("publisher", ctx.Subject, &p); e != nil || !p.Enabled {
		return nil, fmt.Errorf("FORBIDDEN")
	}
	if !hexLen(a.ReportID, 16) || !hexLen(a.ReportHash, 32) || !hexLen(a.SourceDigest, 32) || !hexLen(a.RuleDigest, 32) || !label.MatchString(a.RulesetID) || !label.MatchString(a.RulesetVersion) || a.Schema != "1.0" {
		return nil, fmt.Errorf("INVALID_ANCHOR")
	}
	if !map[string]bool{"PATTERN_SCAN_COMPLETE": true, "MOCK_AI": true, "AI_INCOMPLETE": true, "PARTIAL": true}[a.AnalysisStatus] {
		return nil, fmt.Errorf("INVALID_ANALYSIS_STATUS")
	}
	// Publisher/tx/time supplied in JSON are ignored; identity always comes from runtime context.
	a.Publisher = ctx.Subject
	a.TxID = ""
	a.Timestamp = ""
	oldBytes, e := r.KV.Get("report", a.ReportID)
	if e != nil {
		return nil, e
	}
	if len(oldBytes) > 0 {
		var old Anchor
		if json.Unmarshal(oldBytes, &old) != nil {
			return nil, fmt.Errorf("CORRUPT_STATE")
		}
		comparison := old
		comparison.TxID = ""
		comparison.Timestamp = ""
		x, _ := json.Marshal(a)
		y, _ := json.Marshal(comparison)
		if !bytes.Equal(x, y) {
			return nil, fmt.Errorf("CONFLICT")
		}
		return oldBytes, nil
	}
	var rs RuleSet
	if e = r.read("ruleset", RuleKey(a.RulesetID, a.RulesetVersion), &rs); e != nil {
		return nil, e
	}
	if !rs.Active {
		return nil, fmt.Errorf("RULESET_INACTIVE")
	}
	if rs.Digest != a.RuleDigest {
		return nil, fmt.Errorf("RULE_DIGEST_MISMATCH")
	}
	for _, id := range []string{a.Parent, a.Supersedes} {
		if id == "" {
			continue
		}
		if id == a.ReportID || !hexLen(id, 16) {
			return nil, fmt.Errorf("INVALID_PARENT")
		}
		var parent Anchor
		if e = r.read("report", id, &parent); e != nil {
			return nil, fmt.Errorf("PARENT_NOT_FOUND")
		}
		if parent.Publisher != ctx.Subject {
			return nil, fmt.Errorf("PARENT_OWNER_MISMATCH")
		}
	}
	a.TxID = ctx.TxID
	a.Timestamp = ctx.Timestamp
	return r.write("report", a.ReportID, a)
}

type Memory map[string][]byte

func (m Memory) Get(ns, key string) ([]byte, error) {
	return append([]byte(nil), m[ns+":"+key]...), nil
}
func (m Memory) Put(ns, key string, b []byte) error {
	m[ns+":"+key] = append([]byte(nil), b...)
	return nil
}
