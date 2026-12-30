// Package auditcli implements the audit command-line tools. Exit codes:
// 0 verified, 1 verification failed, 2 usage or I/O error.
package auditcli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Cian2026-goat/ai-governance-gateway/internal/audit"
)

// Verify implements the verify-log command.
func Verify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-log", flag.ContinueOnError)
	fs.SetOutput(stderr)
	logPath := fs.String("log", "", "audit log to verify (JSON Lines)")
	cpPath := fs.String("checkpoints", "", "signed checkpoints file")
	pubPath := fs.String("pub", "", "PEM public key that signed the checkpoints")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *logPath == "" || (*cpPath == "") != (*pubPath == "") {
		fmt.Fprintln(stderr, "usage: verify-log -log FILE [-checkpoints FILE -pub KEY.pub]")
		fmt.Fprintln(stderr, "  -checkpoints and -pub must be given together")
		return 2
	}

	logFile, err := os.Open(*logPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	defer logFile.Close()

	var cpReader io.Reader
	var pub []byte
	if *cpPath != "" {
		cpFile, err := os.Open(*cpPath)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 2
		}
		defer cpFile.Close()
		cpReader = cpFile
		pemBytes, err := os.ReadFile(*pubPath)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 2
		}
		pub, err = audit.ParsePublicKeyPEM(pemBytes)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 2
		}
	}

	rep, err := audit.Verify(logFile, cpReader, pub)
	if err != nil {
		var ve *audit.VerifyError
		if errors.As(err, &ve) {
			fmt.Fprintln(stderr, "FAIL:", ve)
			return 1
		}
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}

	if rep.Entries == 0 {
		fmt.Fprintln(stdout, "OK    log: empty")
	} else {
		fmt.Fprintf(stdout, "OK    log: %d entries, hash chain intact (seq 1 to %d)\n", rep.Entries, rep.LastSeq)
	}
	if rep.Checkpoints > 0 {
		fmt.Fprintf(stdout, "OK    checkpoints: %d signature(s) verified with key %s, latest covers entry %d\n",
			rep.Checkpoints, rep.KeyID, rep.AnchoredSeq)
	}
	switch {
	case cpReader == nil:
		fmt.Fprintln(stdout, "WARN  no checkpoints supplied: this shows the log is internally consistent, not that it is complete or has not been rewritten")
	case rep.Checkpoints == 0:
		fmt.Fprintln(stdout, "WARN  the checkpoints file is empty: nothing anchors the log")
	case rep.Unanchored > 0:
		fmt.Fprintf(stdout, "WARN  %d entries after entry %d are not anchored by a checkpoint: removing or rewriting them cannot be detected until a newer checkpoint is published\n",
			rep.Unanchored, rep.AnchoredSeq)
	}
	return 0
}
