// Command modsec-sum summarises ModSecurity audit logs to help tune the
// OWASP Core Rule Set and spot attacks.
package main

import (
	"os"

	"github.com/thanhan92f1/modsec-sum/internal/cli"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, version))
}
