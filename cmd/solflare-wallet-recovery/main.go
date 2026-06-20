// Command solflare-wallet-recovery inspects a Solflare vault file, tries a
// candidate passphrase list offline, and exports derivation paths.
package main

import (
	"encoding/json"
	"flag"
