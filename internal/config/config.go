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
