package solflarewallet

import (
	"encoding/json"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	vault, err := EncryptVault("correct horse", []byte("vault-payload"), 64)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	raw, err := json.Marshal(vault)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	parsed, err := ParseVault(raw)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if _, ok := DecryptVault(parsed, "wrong guess"); ok {
