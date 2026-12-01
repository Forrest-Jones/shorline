// Package model defines the finding types shared by every shorline scanner.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Category is the scanner that produced a finding.
type Category string

const (
	CatCode       Category = "code"
	CatCert       Category = "certificate"
	CatKey        Category = "key"
	CatNetwork    Category = "network"
	CatDependency Category = "dependency"
)

// QuantumStatus classifies an algorithm against a cryptanalytically relevant
// quantum computer (CRQC).
type QuantumStatus string

const (
	// Vulnerable: broken by Shor's algorithm (RSA, ECC, DH, DSA).
	Vulnerable QuantumStatus = "quantum-vulnerable"
	// Weakened: security reduced by Grover's algorithm (e.g. AES-128) but not broken.
	Weakened QuantumStatus = "quantum-weakened"
	// ClassicallyBroken: already insecure today, regardless of quantum (MD5, SHA-1, DES, RC4).
	ClassicallyBroken QuantumStatus = "classically-broken"
	// Hybrid: classical + post-quantum combined (e.g. X25519MLKEM768).
	Hybrid QuantumStatus = "hybrid-pqc"
	// Resistant: NIST PQC (ML-KEM, ML-DSA, SLH-DSA) or adequate symmetric/hash.
	Resistant QuantumStatus = "quantum-resistant"
	// Unknown: crypto-relevant, but algorithm could not be determined.
	Unknown QuantumStatus = "unknown"
)

// Location points at where the evidence was found.
type Location struct {
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
	Column int    `json:"column,omitempty"`
	Target string `json:"target,omitempty"` // host:port for network findings
}

// Finding is a single piece of cryptographic evidence.
type Finding struct {
	RuleID        string            `json:"ruleId"`
	Category      Category          `json:"category"`
	Title         string            `json:"title"`
	Algorithm     string            `json:"algorithm"` // canonical KB name, e.g. "RSA", "ECDH", "AES-128"
	Primitive     string            `json:"primitive"` // CycloneDX primitive: pke, signature, kem, key-agree, hash, block-cipher, ...
	KeySize       int               `json:"keySize,omitempty"`
	Curve         string            `json:"curve,omitempty"`
	Library       string            `json:"library,omitempty"`
	Language      string            `json:"language,omitempty"`
	Location      Location          `json:"location"`
	Snippet       string            `json:"snippet,omitempty"`
	Confidence    string            `json:"confidence"` // high | medium | low
	QuantumStatus QuantumStatus     `json:"quantumStatus"`
	Replacement   string            `json:"replacement,omitempty"`
	Standards     []string          `json:"standards,omitempty"`
	Details       map[string]string `json:"details,omitempty"`
	Expires       string            `json:"expires,omitempty"` // RFC3339 for certificates
	// Filled by the risk engine.
	RiskScore int     `json:"riskScore"`
	Severity  string  `json:"severity"` // critical | high | medium | low | info
	MoscaGap  float64 `json:"moscaGapYears"`
	RiskNote  string  `json:"riskNote,omitempty"`
	ShelfLife float64 `json:"shelfLifeYears"`
	// Fingerprint is stable across line moves; used for baselines.
	Fingerprint string `json:"fingerprint"`
}

// ComputeFingerprint derives a stable identifier from rule, file/target and normalized snippet.
func (f *Finding) ComputeFingerprint() {
	norm := strings.Join(strings.Fields(f.Snippet), " ")
	where := f.Location.File
	if where == "" {
		where = f.Location.Target
	}
	h := sha256.Sum256([]byte(f.RuleID + "|" + where + "|" + f.Algorithm + "|" + norm + "|" + f.Details["subject"] + f.Details["package"]))
	f.Fingerprint = hex.EncodeToString(h[:12])
}

// IsQuantumRelevant reports whether a finding needs migration action.
func (f *Finding) NeedsAction() bool {
	switch f.QuantumStatus {
	case Vulnerable, Weakened, ClassicallyBroken, Unknown:
		return true
	}
	return false
}
