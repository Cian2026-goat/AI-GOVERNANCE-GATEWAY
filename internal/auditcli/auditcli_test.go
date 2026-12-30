package auditcli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Cian2026-goat/ai-governance-gateway/internal/audit"
	"github.com/Cian2026-goat/ai-governance-gateway/internal/policy"
)

var policyFile = filepath.Join("..", "..", "policies.example.yaml")

type run struct {
	code        int
	out, errOut string
}

func admin(args ...string) run {
	var o, e bytes.Buffer
	c := Admin(args, &o, &e)
	return run{c, o.String(), e.String()}
}

func verify(args ...string) run {
	var o, e bytes.Buffer
	c := Verify(args, &o, &e)
	return run{c, o.String(), e.String()}
}

func makeDemo(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "demo")
	if r := admin("demo", "-dir", dir, "-policy", policyFile); r.code != 0 {
		t.Fatalf("demo failed: %+v", r)
	}
	return dir
}

func verifyDemo(dir string) run {
	return verify("-log", filepath.Join(dir, "audit.jsonl"),
		"-checkpoints", filepath.Join(dir, "checkpoints.jsonl"),
		"-pub", filepath.Join(dir, "audit-signing.pub"))
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func writeLines(t *testing.T, path string, lines []string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDemoVerifies(t *testing.T) {
	dir := makeDemo(t)
	r := verifyDemo(dir)
	if r.code != 0 {
		t.Fatalf("verify failed: %+v", r)
	}
	for _, want := range []string{"6 entries", "1 signature(s) verified", "covers entry 4", "2 entries after entry 4 are not anchored"} {
		if !strings.Contains(r.out, want) {
			t.Errorf("output lacks %q:\n%s", want, r.out)
		}
	}
}

func TestDemoDecisionsComeFromTheRealPolicy(t *testing.T) {
	dir := makeDemo(t)
	var decisions []string
	for _, l := range readLines(t, filepath.Join(dir, "audit.jsonl")) {
		var e audit.Entry
		_ = decodeEntry(l, &e)
		decisions = append(decisions, e.Decision)
		if strings.Contains(l, "Summarise") || strings.Contains(l, "synthetic") {
			t.Errorf("log line contains input text: %s", l)
		}
	}
	want := []string{"ALLOW", "REDACT", "BLOCK", "BLOCK", "ALLOW", "REDACT"}
	if strings.Join(decisions, ",") != strings.Join(want, ",") {
		t.Errorf("decisions = %v, want %v", decisions, want)
	}
}

func TestVerifyDetectsTamperingAndTruncation(t *testing.T) {
	t.Run("one changed word", func(t *testing.T) {
		dir := makeDemo(t)
		p := filepath.Join(dir, "audit.jsonl")
		lines := readLines(t, p)
		if !strings.Contains(lines[2], `"decision":"BLOCK"`) {
			t.Fatal("test bug: expected a BLOCK on line 3")
		}
		lines[2] = strings.Replace(lines[2], `"decision":"BLOCK"`, `"decision":"ALLOW"`, 1)
		writeLines(t, p, lines)
		r := verifyDemo(dir)
		if r.code != 1 || !strings.Contains(r.errOut, "FAIL: log line 3 (seq 3)") {
			t.Errorf("got %+v", r)
		}
	})
	t.Run("truncated below the checkpoint", func(t *testing.T) {
		dir := makeDemo(t)
		p := filepath.Join(dir, "audit.jsonl")
		writeLines(t, p, readLines(t, p)[:3])
		r := verifyDemo(dir)
		if r.code != 1 || !strings.Contains(r.errOut, "truncated or replaced") {
			t.Errorf("got %+v", r)
		}
	})
	t.Run("removing only unanchored entries is not detected", func(t *testing.T) {
		// A documented limit: it stays invisible until a newer checkpoint exists.
		dir := makeDemo(t)
		p := filepath.Join(dir, "audit.jsonl")
		writeLines(t, p, readLines(t, p)[:4])
		if r := verifyDemo(dir); r.code != 0 {
			t.Errorf("got %+v", r)
		}
	})
	t.Run("without checkpoints a warning is printed", func(t *testing.T) {
		dir := makeDemo(t)
		r := verify("-log", filepath.Join(dir, "audit.jsonl"))
		if r.code != 0 || !strings.Contains(r.out, "no checkpoints supplied") {
			t.Errorf("got %+v", r)
		}
	})
	t.Run("checkpoint made with another key", func(t *testing.T) {
		dir := makeDemo(t)
		other := t.TempDir()
		if r := admin("keygen", "-dir", other); r.code != 0 {
			t.Fatal(r)
		}
		r := verify("-log", filepath.Join(dir, "audit.jsonl"),
			"-checkpoints", filepath.Join(dir, "checkpoints.jsonl"),
			"-pub", filepath.Join(other, "audit-signing.pub"))
		if r.code != 1 || !strings.Contains(r.errOut, "signed by key") {
			t.Errorf("got %+v", r)
		}
	})
}

func TestVerifyUsageAndIOErrors(t *testing.T) {
	dir := makeDemo(t)
	log := filepath.Join(dir, "audit.jsonl")
	for name, args := range map[string][]string{
		"no arguments":             {},
		"checkpoints without pub":  {"-log", log, "-checkpoints", filepath.Join(dir, "checkpoints.jsonl")},
		"pub without checkpoints":  {"-log", log, "-pub", filepath.Join(dir, "audit-signing.pub")},
		"missing log file":         {"-log", filepath.Join(dir, "nope")},
		"unreadable public key":    {"-log", log, "-checkpoints", filepath.Join(dir, "checkpoints.jsonl"), "-pub", log},
		"unknown flag":             {"-bogus"},
		"missing checkpoints file": {"-log", log, "-checkpoints", filepath.Join(dir, "nope"), "-pub", filepath.Join(dir, "audit-signing.pub")},
	} {
		t.Run(name, func(t *testing.T) {
			if r := verify(args...); r.code != 2 {
				t.Errorf("exit code = %d, want 2: %+v", r.code, r)
			}
		})
	}
}

func TestKeygen(t *testing.T) {
	dir := t.TempDir()
	r := admin("keygen", "-dir", dir)
	if r.code != 0 || !strings.Contains(r.out, "key ID") {
		t.Fatalf("got %+v", r)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(dir, "audit-signing.key"))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("private key mode = %v, err %v", fi.Mode().Perm(), err)
		}
	}
	before, _ := os.ReadFile(filepath.Join(dir, "audit-signing.key"))
	if r := admin("keygen", "-dir", dir); r.code != 2 {
		t.Errorf("second keygen overwrote keys: %+v", r)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "audit-signing.key"))
	if !bytes.Equal(before, after) {
		t.Error("existing private key was modified")
	}
}

func TestCheckpointCommand(t *testing.T) {
	dir := t.TempDir()
	if r := admin("keygen", "-dir", dir); r.code != 0 {
		t.Fatal(r)
	}
	logPath := filepath.Join(dir, "audit.jsonl")
	cpPath := filepath.Join(dir, "cp.jsonl")
	key := filepath.Join(dir, "audit-signing.key")

	// An empty or missing log cannot be checkpointed.
	if r := admin("checkpoint", "-log", logPath, "-key", key, "-out", cpPath); r.code != 2 {
		t.Errorf("checkpointed a missing log: %+v", r)
	}

	l, err := audit.Open(logPath, audit.Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		if _, err := l.Append(audit.Record{CorrID: "c", Client: "k", Route: "/r", Phase: audit.PhaseRequest,
			Decision: policy.Allow, Rules: []string{}, Entities: map[string]int{}}); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()

	if r := admin("checkpoint", "-log", logPath, "-key", key, "-out", cpPath); r.code != 0 || !strings.Contains(r.out, "entry 3") {
		t.Fatalf("got %+v", r)
	}
	v := verify("-log", logPath, "-checkpoints", cpPath, "-pub", filepath.Join(dir, "audit-signing.pub"))
	if v.code != 0 || strings.Contains(v.out, "not anchored") {
		t.Errorf("got %+v", v)
	}

	// It refuses to sign a log that does not verify.
	lines := readLines(t, logPath)
	lines[1] = strings.Replace(lines[1], `"client":"k"`, `"client":"x"`, 1)
	writeLines(t, logPath, lines)
	if r := admin("checkpoint", "-log", logPath, "-key", key, "-out", cpPath); r.code != 2 || !strings.Contains(r.errOut, "does not verify") {
		t.Errorf("signed a tampered log: %+v", r)
	}
}

func TestAdminUsage(t *testing.T) {
	if r := admin(); r.code != 2 || !strings.Contains(r.errOut, "usage") {
		t.Errorf("no arguments: %+v", r)
	}
	if r := admin("explode"); r.code != 2 || !strings.Contains(r.errOut, "unknown command") {
		t.Errorf("unknown command: %+v", r)
	}
	dir := makeDemo(t)
	if r := admin("demo", "-dir", dir, "-policy", policyFile); r.code != 2 || !strings.Contains(r.errOut, "already exists") {
		t.Errorf("demo overwrote an existing log: %+v", r)
	}
	if r := admin("demo", "-dir", filepath.Join(t.TempDir(), "x"), "-policy", filepath.Join(t.TempDir(), "missing.yaml")); r.code != 2 {
		t.Errorf("demo with a missing policy: %+v", r)
	}
}

func decodeEntry(line string, e *audit.Entry) error {
	dec := json.NewDecoder(strings.NewReader(line))
	return dec.Decode(e)
}
