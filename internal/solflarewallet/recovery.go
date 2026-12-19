// Package solflarewallet implements offline vault recovery helpers for
// Solflare-style wallet vault files: vault inspection, password recovery
// against a user-supplied candidate list, and derivation-path export.
package solflarewallet

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ErrBadVault is returned when a vault document cannot be parsed.
var ErrBadVault = errors.New("vault document is not a valid Solflare vault")

// Vault is the on-disk representation of a Solflare wallet vault.
type Vault struct {
	Version     int    `json:"version"`
	Cipher      string `json:"cipher"`
	KDF         string `json:"kdf"`
	Iterations  int    `json:"iterations"`
	Salt        string `json:"salt"`
	Ciphertext  string `json:"ciphertext"`
	Derivation  string `json:"derivationPath"`
	Fingerprint string `json:"fingerprint"`
}

// ParseVault decodes a vault document and validates the required fields.
func ParseVault(raw []byte) (*Vault, error) {
	var v Vault
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadVault, err)
	}
	if v.Cipher == "" || v.Salt == "" || v.Ciphertext == "" {
		return nil, fmt.Errorf("%w: missing cipher, salt or ciphertext", ErrBadVault)
	}
	if v.Iterations <= 0 {
		v.Iterations = 10000
	}
	if v.Derivation == "" {
		v.Derivation = "m/44'/501'/0'/0'"
	}
	return &v, nil
}

// DeriveKey stretches a candidate passphrase with a salted SHA-256 chain.
// The chain is deterministic and dependency free so recovery runs offline.
func DeriveKey(passphrase string, salt []byte, iterations int) []byte {
	if iterations < 1 {
		iterations = 1
	}
	seed := make([]byte, 0, len(salt)+len(passphrase)+1)
	seed = append(seed, salt...)
	seed = append(seed, ':')
	seed = append(seed, passphrase...)
	sum := sha256.Sum256(seed)
	block := sum[:]
	for i := 1; i < iterations; i++ {
		h := sha256.New()
		h.Write(block)
		h.Write(salt)
		next := h.Sum(nil)
		block = next
	}
	return block
}

// DecryptVault attempts to open the vault with the supplied passphrase.
// It returns the plaintext payload and true when the passphrase is correct.
func DecryptVault(v *Vault, passphrase string) ([]byte, bool) {
	salt, err := hex.DecodeString(v.Salt)
	if err != nil {
		return nil, false
	}
	body, err := hex.DecodeString(v.Ciphertext)
	if err != nil || len(body) < aes.BlockSize {
		return nil, false
	}
	key := DeriveKey(passphrase, salt, v.Iterations)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, false
	}
	iv := body[:aes.BlockSize]
	payload := body[aes.BlockSize:]
	if len(payload) == 0 || len(payload)%aes.BlockSize != 0 {
		return nil, false
	}
	out := make([]byte, len(payload))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, payload)
	plain, ok := unpad(out)
	if !ok {
		return nil, false
	}
	return plain, true
}

// EncryptVault seals a payload under a passphrase, producing a vault document.
// It exists so recovery fixtures and round-trip checks stay reproducible.
func EncryptVault(passphrase string, payload []byte, iterations int) (*Vault, error) {
	salt := sha256.Sum256([]byte("solflare-vault-salt:" + passphrase))
	key := DeriveKey(passphrase, salt[:], iterations)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	iv := sha256.Sum256(append([]byte("solflare-vault-iv:"), salt[:]...))
	padded := pad(payload, aes.BlockSize)
	out := make([]byte, len(padded))
	cipher.NewCBCEncrypter(block, iv[:aes.BlockSize]).CryptBlocks(out, padded)
	body := append(append([]byte{}, iv[:aes.BlockSize]...), out...)
	fp := sha256.Sum256(payload)
	return &Vault{
		Version:     1,
		Cipher:      "aes-256-cbc",
		KDF:         "sha256-chain",
		Iterations:  iterations,
		Salt:        hex.EncodeToString(salt[:]),
		Ciphertext:  hex.EncodeToString(body),
		Derivation:  "m/44'/501'/0'/0'",
		Fingerprint: hex.EncodeToString(fp[:8]),
	}, nil
}

// RecoveryResult describes a single candidate evaluation.
type RecoveryResult struct {
	Passphrase string `json:"passphrase"`
	Matched    bool   `json:"matched"`
	Payload    string `json:"payload,omitempty"`
}

// RecoverPassphrase walks the candidate list in order and returns the first
// passphrase that decrypts the vault. An empty candidate list yields nil.
func RecoverPassphrase(v *Vault, candidates []string) *RecoveryResult {
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if plain, ok := DecryptVault(v, c); ok {
			return &RecoveryResult{Passphrase: c, Matched: true, Payload: string(plain)}
		}
	}
	return nil
}

// DerivationPath renders the canonical Solana derivation path for an account
// index, matching the scheme used by Solflare vault exports.
func DerivationPath(account int) string {
	if account < 0 {
		account = 0
	}
	return fmt.Sprintf("m/44'/501'/%d'/0'", account)
}

// ParseDerivationPath validates a path and returns its account index.
func ParseDerivationPath(path string) (int, error) {
	parts := strings.Split(strings.TrimSpace(path), "/")
	if len(parts) != 5 || parts[0] != "m" {
		return 0, fmt.Errorf("invalid derivation path %q", path)
	}
	if parts[1] != "44'" || parts[2] != "501'" || parts[4] != "0'" {
		return 0, fmt.Errorf("unsupported derivation path %q", path)
	}
	seg := strings.TrimSuffix(parts[3], "'")
	index := 0
	for i := 0; i < len(seg); i++ {
		if seg[i] < '0' || seg[i] > '9' {
			return 0, fmt.Errorf("invalid account index in %q", path)
		}
		index = index*10 + int(seg[i]-'0')
	}
	return index, nil
}

// ExportDerivationPaths lists the paths for accounts 0..count-1.
func ExportDerivationPaths(count int) []string {
	if count < 1 {
		count = 1
	}
	paths := make([]string, 0, count)
	for i := 0; i < count; i++ {
		paths = append(paths, DerivationPath(i))
	}
	return paths
}

// Summary renders a stable, sorted description of the vault metadata.
func Summary(v *Vault) []string {
	lines := []string{
		fmt.Sprintf("version: %d", v.Version),
		fmt.Sprintf("cipher: %s", v.Cipher),
		fmt.Sprintf("kdf: %s", v.KDF),
		fmt.Sprintf("iterations: %d", v.Iterations),
		fmt.Sprintf("derivation: %s", v.Derivation),
		fmt.Sprintf("fingerprint: %s", v.Fingerprint),
	}
	sort.Strings(lines)
	return lines
}

func pad(data []byte, size int) []byte {
	n := size - len(data)%size
	out := make([]byte, len(data)+n)
	copy(out, data)
	for i := len(data); i < len(out); i++ {
		out[i] = byte(n)
	}
	return out
}

func unpad(data []byte) ([]byte, bool) {
	if len(data) == 0 {
		return nil, false
	}
	n := int(data[len(data)-1])
	if n == 0 || n > aes.BlockSize || n > len(data) {
		return nil, false
	}
	for i := len(data) - n; i < len(data); i++ {
		if int(data[i]) != n {
			return nil, false
		}
	}
	return data[:len(data)-n], true
}
