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
		t.Fatal("expected wrong passphrase to fail")
	}
	plain, ok := DecryptVault(parsed, "correct horse")
	if !ok {
		t.Fatal("expected correct passphrase to decrypt")
	}
	if string(plain) != "vault-payload" {
		t.Fatalf("unexpected payload %q", plain)
	}
}

func TestRecoverPassphraseAndDerivationPaths(t *testing.T) {
	vault, err := EncryptVault("seed-phrase-42", []byte("seed material"), 32)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	result := RecoverPassphrase(vault, []string{"alpha", "seed-phrase-42", "omega"})
	if result == nil || !result.Matched {
		t.Fatal("expected a matched candidate")
	}
	if result.Passphrase != "seed-phrase-42" {
		t.Fatalf("unexpected candidate %q", result.Passphrase)
	}
	paths := ExportDerivationPaths(3)
	if len(paths) != 3 || paths[0] != "m/44'/501'/0'/0'" || paths[2] != "m/44'/501'/2'/0'" {
		t.Fatalf("unexpected paths %v", paths)
	}
	index, err := ParseDerivationPath(paths[1])
	if err != nil || index != 1 {
		t.Fatalf("parse path: index=%d err=%v", index, err)
	}
	if _, err := ParseDerivationPath("m/44'/0'/0'/0'"); err == nil {
		t.Fatal("expected unsupported path to be rejected")
	}
}
