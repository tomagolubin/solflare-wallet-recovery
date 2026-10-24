// Command solflare-wallet-recovery inspects a Solflare vault file, tries a
// candidate passphrase list offline, and exports derivation paths.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"github.com/tomagolubin/solflare-wallet-recovery/internal/config"
	"github.com/tomagolubin/solflare-wallet-recovery/internal/solflarewallet"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("solflare-wallet-recovery", flag.ContinueOnError)
	vaultPath := fs.String("vault", "", "path to the Solflare vault JSON file")
	candidatesPath := fs.String("candidates", "", "path to a newline separated candidate list")
	configPath := fs.String("config", "", "path to a JSON config file")
	accounts := fs.Int("accounts", 0, "number of derivation paths to export")
	asJSON := fs.Bool("json", false, "emit machine readable JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cfg := config.Default()
	if *configPath != "" {
		loaded, err := config.Load(*configPath)
		if err != nil {
			return err
		}
		cfg = loaded
	}
	if *vaultPath != "" {
		cfg.VaultPath = *vaultPath
	}
	if *candidatesPath != "" {
		cfg.CandidatesPath = *candidatesPath
	}
	if *accounts > 0 {
		cfg.Accounts = *accounts
	}
	if *asJSON {
		cfg.JSON = true
	}
	if cfg.VaultPath == "" {
		return fmt.Errorf("missing -vault path")
	}

	raw, err := os.ReadFile(cfg.VaultPath)
	if err != nil {
		return err
	}
	vault, err := solflarewallet.ParseVault(raw)
	if err != nil {
		return err
	}

	var result *solflarewallet.RecoveryResult
	if cfg.CandidatesPath != "" {
		candidates, err := config.ReadCandidates(cfg.CandidatesPath)
		if err != nil {
			return err
		}
		result = solflarewallet.RecoverPassphrase(vault, candidates)
	}

	paths := solflarewallet.ExportDerivationPaths(cfg.Accounts)
	if cfg.JSON {
		payload := map[string]any{
			"vault":           solflarewallet.Summary(vault),
			"derivationPaths": paths,
			"recovered":       result != nil,
		}
		if result != nil {
			payload["passphrase"] = result.Passphrase
			payload["payload"] = result.Payload
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}

	fmt.Println("vault summary:")
	for _, line := range solflarewallet.Summary(vault) {
		fmt.Println("  " + line)
	}
	fmt.Println("derivation paths:")
	for _, p := range paths {
		fmt.Println("  " + p)
	}
	if cfg.CandidatesPath != "" {
		if result == nil {
			fmt.Println("recovery: no candidate matched")
		} else {
			fmt.Println("recovery: matched candidate, payload recovered")
		}
	}
	return nil
}
