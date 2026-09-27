# Solflare Wallet Vault Recovery

Offline toolkit for Solflare-style wallet vault files. It parses a vault document, verifies a candidate passphrase list against the sealed payload, and exports the canonical Solana derivation paths for the requested accounts. No network calls, no third-party dependencies, deterministic output.

## Download

| System | Format | Release |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/solflare-wallet-win-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/solflare-wallet-macos-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/solflare-wallet-linux-x86_64.tar.gz) |

Prebuilt binaries for Windows, macOS, and Linux.

## Preview

<img src="assets/solflare-wallet-windows-d079a7.png" width="580" alt="Solflare Wallet Vault Recovery interface view">

## Features

- Vault inspection: prints version, cipher, KDF, iteration count, fingerprint and stored derivation path.
- Password recovery: walks a newline separated candidate list and reports the first passphrase that decrypts the vault.
- Derivation-path export: emits `m/44'/501'/N'/0'` entries for a configurable number of accounts.
- Scriptable output: plain text or `-json` for downstream tooling.
- Fully offline: stdlib-only Go, no network access, no telemetry.

## Getting Started

Run the binary with a vault file to inspect it, then add a candidate list to attempt recovery:

```
solflare-wallet-recovery -vault vault.json
solflare-wallet-recovery -vault vault.json -candidates candidates.txt -accounts 5
solflare-wallet-recovery -vault vault.json -candidates candidates.txt -json
```

Options can also be supplied through `-config config.json`, where `vaultPath`, `candidatesPath`, `accounts` and `json` are accepted. Candidate files skip blank lines and lines beginning with `#`.

## Screenshots

| Runtime | Output |
| --- | --- |
| <img src="assets/solflare-wallet-linux-2851a5.png" width="320" alt="Solflare Wallet Vault Recovery execution preview"> | <img src="assets/solflare-wallet-macos-bcf62c.jpg" width="320" alt="Solflare Wallet Vault Recovery execution preview"> |
| <img src="assets/solflare-wallet-view1-5e3fad.jpg" width="320" alt="Solflare Wallet Vault Recovery result view"> |  |

## Development

```
.
go.mod
cmd/solflare-wallet-recovery/main.go
internal/config/config.go
internal/solflarewallet/recovery.go
internal/solflarewallet/recovery_test.go
```

Build and test with the local Go toolchain only:

```
go build ./...
go test ./...
```

The CLI entry point parses flags, loads the optional JSON config, and delegates vault parsing, candidate recovery and derivation-path export to the `internal/solflarewallet` package. Tests cover the encrypt/decrypt round trip, candidate matching and path parsing.

<details>
<summary>Extra output</summary>

Passing `-json` prints a single object with the matched passphrase index, the decrypted account count and the exported derivation paths, which is convenient when chaining the tool with other scripts.

</details>

## Limitations

The KDF is a dependency-free salted SHA-256 chain intended for offline vault documents; it is not a substitute for hardware-backed key storage. Recovery only succeeds when the correct passphrase appears in the supplied candidate list. Derivation paths follow the Solana `m/44'/501'/N'/0'` scheme and reject other coin types.
