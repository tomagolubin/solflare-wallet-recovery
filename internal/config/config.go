// Package config holds runtime options for the vault recovery CLI.
package config

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
)

// Config is the resolved option set for a single recovery run.
type Config struct {
	VaultPath      string `json:"vaultPath"`
	CandidatesPath string `json:"candidatesPath"`
	Accounts       int    `json:"accounts"`
	JSON           bool   `json:"json"`
}

// Default returns the baseline configuration used when flags are omitted.
func Default() Config {
	return Config{Accounts: 3}
}

// Load reads a JSON config file from disk and merges it over defaults.
func Load(path string) (Config, error) {
	cfg := Default()
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return cfg, errors.New("config file is empty")
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, err
	}
	if cfg.Accounts < 1 {
		cfg.Accounts = 1
	}
	return cfg, nil
}

// ReadCandidates loads one candidate passphrase per line, skipping blanks
// and comment lines that start with a hash.
func ReadCandidates(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, nil
}
