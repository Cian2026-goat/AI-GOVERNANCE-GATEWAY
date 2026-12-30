// Command auditctl manages audit signing keys and checkpoints, and can
// generate a demonstration log.
package main

import (
	"os"

	"github.com/Cian2026-goat/ai-governance-gateway/internal/auditcli"
)

func main() { os.Exit(auditcli.Admin(os.Args[1:], os.Stdout, os.Stderr)) }
