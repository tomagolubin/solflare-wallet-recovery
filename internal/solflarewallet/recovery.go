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

