// Command verify-log checks an audit log and its signed checkpoints. It
// contains no signing code and needs no secret: an auditor only needs the
// log, the checkpoints and the public key.
package main

import (
	"os"

	"github.com/Cian2026-goat/ai-governance-gateway/internal/auditcli"
)

func main() { os.Exit(auditcli.Verify(os.Args[1:], os.Stdout, os.Stderr)) }
