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
