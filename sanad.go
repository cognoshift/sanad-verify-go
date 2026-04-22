// Package sanad implements offline verification of Sanad Sign attestations.
// Byte-identical canonical form and protocol as @cognoshift/sanad-verify (Node)
// and sanad-verify (Python). Zero external deps — uses only the Go standard
// library. Apache-2.0.
//
// Usage:
//
//	import "github.com/cognoshift/sanad-verify-go"
//
//	result, err := sanad.VerifyAttestation(sanad.AttestationRow{
//	    SBOM:       sbomMap,
//	    Signature:  "base64...",
//	    PublicKey:  "base64 SPKI...",
//	    SBOMHash:   "hex...",
//	})
//	if err != nil { /* ... */ }
//	fmt.Println(result.Valid)
package sanad

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Genesis is the tenant-chain anchor constant.
const Genesis = "SANAD_SIGN_GENESIS_2026"

// AttestationRow is the minimal row shape required for single-attestation verification.
type AttestationRow struct {
	SBOM      interface{} `json:"sbom"`
	Signature string      `json:"signature"`
	PublicKey string      `json:"public_key"`
	SBOMHash  string      `json:"sbom_hash,omitempty"`
}

// AttestationResult is the verify-attestation outcome.
type AttestationResult struct {
	Valid          bool   `json:"valid"`
	SignatureValid bool   `json:"signature_valid"`
	HashMatch      bool   `json:"hash_match"`
	ComputedHash   string `json:"computed_hash"`
}

// ChainEntry is the minimal row shape required for chain replay.
type ChainEntry struct {
	ID         string `json:"id,omitempty"`
	EventHash  string `json:"event_hash"`
	ChainHash  string `json:"chain_hash"`
}

// ChainMismatch describes where the chain diverges on failed replay.
type ChainMismatch struct {
	Index         int    `json:"index"`
	ID            string `json:"id,omitempty"`
	ExpectedPrev  string `json:"expected_prev,omitempty"`
	GotChainHash  string `json:"got_chain_hash,omitempty"`
	Recomputed    string `json:"recomputed,omitempty"`
	Reason        string `json:"reason,omitempty"`
}

// ChainResult is the replay outcome.
type ChainResult struct {
	Valid          bool           `json:"valid"`
	Length         int            `json:"length"`
	BreakAt        string         `json:"break_at,omitempty"`
	FirstMismatch  *ChainMismatch `json:"first_mismatch,omitempty"`
}

// Canonicalize returns the deterministic JSON encoding of value — sorted object
// keys (recursive), arrays preserved, compact separators, UTF-8 preserved.
// Byte-identical to the Node and Python reference implementations.
func Canonicalize(value interface{}) (string, error) {
	normalized, err := normalize(value)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	if err := writeCanonical(&b, normalized); err != nil {
		return "", err
	}
	return b.String(), nil
}

// SHA256Hex returns the lowercase hex SHA-256 digest of the given string.
func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// VerifyAttestation verifies a single Sanad Sign attestation purely locally.
func VerifyAttestation(row AttestationRow) (AttestationResult, error) {
	var res AttestationResult
	if row.SBOM == nil {
		return res, errors.New("row.sbom is required")
	}
	if row.Signature == "" {
		return res, errors.New("row.signature is required")
	}
	if row.PublicKey == "" {
		return res, errors.New("row.public_key is required")
	}

	canonical, err := Canonicalize(row.SBOM)
	if err != nil {
		return res, fmt.Errorf("canonicalize: %w", err)
	}
	computed := SHA256Hex(canonical)
	claimed := row.SBOMHash
	if claimed == "" {
		claimed = computed
	}
	res.ComputedHash = computed
	res.HashMatch = claimed == computed

	keyDER, err := base64.StdEncoding.DecodeString(row.PublicKey)
	if err != nil {
		return res, nil
	}
	pubKeyGeneric, err := x509.ParsePKIXPublicKey(keyDER)
	if err != nil {
		return res, nil
	}
	pubKey, ok := pubKeyGeneric.(ed25519.PublicKey)
	if !ok {
		return res, nil
	}
	sig, err := base64.StdEncoding.DecodeString(row.Signature)
	if err != nil {
		return res, nil
	}

	res.SignatureValid = ed25519.Verify(pubKey, []byte(computed), sig)
	res.Valid = res.HashMatch && res.SignatureValid
	return res, nil
}

// VerifyChain replays a per-tenant hash chain and reports where it breaks.
// Entries must be ordered ascending by (created_at, id) exactly as the DB
// trigger inserted them.
func VerifyChain(entries []ChainEntry, genesis string) ChainResult {
	if genesis == "" {
		genesis = Genesis
	}
	result := ChainResult{Length: len(entries)}
	prev := genesis
	for i, row := range entries {
		recomputed := SHA256Hex(row.EventHash + prev)
		if recomputed != row.ChainHash {
			mismatch := ChainMismatch{
				Index:        i,
				ID:           row.ID,
				ExpectedPrev: prev,
				GotChainHash: row.ChainHash,
				Recomputed:   recomputed,
			}
			result.BreakAt = row.ID
			result.FirstMismatch = &mismatch
			return result
		}
		prev = row.ChainHash
	}
	result.Valid = true
	return result
}

// ─── internal canonicalisation helpers ─────────────────────────────────────

// normalize recursively sorts map keys while preserving array order.
// Returns a data structure suitable for stable-JSON writing.
func normalize(value interface{}) (interface{}, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var parsed interface{}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	if err := decoder.Decode(&parsed); err != nil {
		return nil, err
	}
	return sortKeys(parsed), nil
}

func sortKeys(v interface{}) interface{} {
	switch x := v.(type) {
	case map[string]interface{}:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		sorted := make([]keyValue, len(keys))
		for i, k := range keys {
			sorted[i] = keyValue{k, sortKeys(x[k])}
		}
		return sorted
	case []interface{}:
		out := make([]interface{}, len(x))
		for i, it := range x {
			out[i] = sortKeys(it)
		}
		return out
	default:
		return v
	}
}

type keyValue struct {
	K string
	V interface{}
}

// writeCanonical emits JSON with no whitespace, sorted keys (already sorted
// via keyValue slices), arrays preserved, and strings serialised by Go's
// standard encoding/json — which matches JS's JSON.stringify (no ASCII
// escaping of representable UTF-8 code points).
func writeCanonical(b *strings.Builder, v interface{}) error {
	switch x := v.(type) {
	case []keyValue:
		b.WriteByte('{')
		for i, kv := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			raw, err := json.Marshal(kv.K)
			if err != nil {
				return err
			}
			b.Write(raw)
			b.WriteByte(':')
			if err := writeCanonical(b, kv.V); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case []interface{}:
		b.WriteByte('[')
		for i, it := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeCanonical(b, it); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case nil:
		b.WriteString("null")
	default:
		raw, err := json.Marshal(x)
		if err != nil {
			return err
		}
		b.Write(raw)
	}
	return nil
}
