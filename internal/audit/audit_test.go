package audit

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Cian2026-goat/ai-governance-gateway/internal/policy"
)

var (
	t0       = time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC)
	testPriv = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	testPub  = testPriv.Public().(ed25519.PublicKey)
	digest   = strings.Repeat("ab", 32)
)

func fakeClock() func() time.Time {
	var mu sync.Mutex
	i := 0
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		i++
		return t0.Add(time.Duration(i) * time.Second)
	}
}

func rec(i int) Record {
	decisions := []policy.Decision{policy.Allow, policy.Redact, policy.Block}
	d := decisions[i%3]
	r := Record{
		CorrID: fmt.Sprintf("c-%04d", i), Client: "app-1", Route: "/v1/chat/completions",
		Phase: PhaseRequest, PolicyName: "test-policy", PolicyDigest: digest,
		Decision: d, Rules: []string{}, Entities: map[string]int{},
	}
	if d == policy.Redact {
		r.Rules, r.Entities = []string{"pii-email"}, map[string]int{"email": 1 + i}
	}
	if d == policy.Block {
		r.Rules, r.Entities = []string{"secret-api-key"}, map[string]int{"api_key": 1}
	}
	return r
}

func tmp(t *testing.T, name string) string { return filepath.Join(t.TempDir(), name) }

// build writes n entries and returns the log path.
func build(t *testing.T, n int) string {
	t.Helper()
	path := tmp(t, "audit.jsonl")
	l, err := Open(path, Options{Clock: fakeClock(), NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= n; i++ {
		if _, err := l.Append(rec(i)); err != nil {
			t.Fatalf("Append %d: %v", i, err)
		}
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func readLines(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.TrimSuffix(string(b), "\n")
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

func joinLines(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

func verifyStr(log string, cp string, pub ed25519.PublicKey) (*Report, error) {
	var cpr *strings.Reader
	if cp != "" {
		cpr = strings.NewReader(cp)
		return Verify(strings.NewReader(log), cpr, pub)
	}
	return Verify(strings.NewReader(log), nil, nil)
}

func mustVerify(t *testing.T, log, cp string) *Report {
	t.Helper()
	rep, err := verifyStr(log, cp, testPub)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return rep
}

func wantVerifyError(t *testing.T, err error, line int, contains string) {
	t.Helper()
	var ve *VerifyError
	if !errors.As(err, &ve) {
		t.Fatalf("error = %v (%T), want *VerifyError", err, err)
	}
	if line != 0 && ve.Line != line {
		t.Errorf("error at line %d, want line %d: %v", ve.Line, line, err)
	}
	if !strings.Contains(err.Error(), contains) {
		t.Errorf("error = %v\nwant it to contain %q", err, contains)
	}
}

// rewriteChain simulates an attacker who knows the format but holds no key:
// it applies mutate to each entry and recomputes the whole chain.
func rewriteChain(t *testing.T, lines []string, mutate func(i int, e *Entry)) []string {
	t.Helper()
	out := make([]string, 0, len(lines))
	prev := GenesisHash
	for i, line := range lines {
		var e Entry
		if err := decodeStrict([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		mutate(i, &e)
		e.PrevHash = prev
		h, err := entryHash(e)
		if err != nil {
			t.Fatal(err)
		}
		e.Hash, prev = h, h
		b, err := encode(e)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(b))
	}
	return out
}

// makeCheckpoints returns a log of 6 entries and a checkpoint made after the
// 4th, so that entries 5 and 6 are not anchored.
func makeCheckpoints(t *testing.T) (logLines []string, cp string) {
	t.Helper()
	path := tmp(t, "audit.jsonl")
	l, err := Open(path, Options{Clock: fakeClock(), NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for i := 1; i <= 4; i++ {
		if _, err := l.Append(rec(i)); err != nil {
			t.Fatal(err)
		}
	}
	c, err := l.Checkpoint(testPriv)
	if err != nil {
		t.Fatal(err)
	}
	line, _ := EncodeCheckpoint(c)
	for i := 5; i <= 6; i++ {
		if _, err := l.Append(rec(i)); err != nil {
			t.Fatal(err)
		}
	}
	return readLines(t, path), string(line) + "\n"
}

func TestAppendAndVerify(t *testing.T) {
	path := build(t, 6)
	lines := readLines(t, path)
	if len(lines) != 6 {
		t.Fatalf("%d lines, want 6", len(lines))
	}
	rep := mustVerify(t, joinLines(lines), "")
	if rep.Entries != 6 || rep.LastSeq != 6 || rep.Checkpoints != 0 || rep.AnchoredSeq != 0 || rep.Unanchored != 6 {
		t.Errorf("report = %+v", rep)
	}
	var first, second Entry
	_ = decodeStrict([]byte(lines[0]), &first)
	_ = decodeStrict([]byte(lines[1]), &second)
	if first.PrevHash != GenesisHash || second.PrevHash != first.Hash {
		t.Error("chain not linked")
	}
	if first.TS != "2026-12-29T10:00:01.000Z" {
		t.Errorf("ts = %q", first.TS)
	}
	if got := rep.LastHash; len(got) != 64 {
		t.Errorf("last hash = %q", got)
	}
}

func TestEmptyLogVerifies(t *testing.T) {
	rep, err := verifyStr("", "", nil)
	if err != nil || rep.Entries != 0 {
		t.Fatalf("rep=%+v err=%v", rep, err)
	}
}

func TestVerifyDetectsSingleChanges(t *testing.T) {
	lines := readLines(t, build(t, 6))
	tests := []struct {
		name     string
		mutate   func(l []string) string
		line     int
		contains string
	}{
		{"decision changed", func(l []string) string {
			l[1] = strings.Replace(l[1], `"decision":"BLOCK"`, `"decision":"ALLOW"`, 1)
			return joinLines(l)
		}, 2, "entry modified"},
		{"client changed", func(l []string) string {
			l[2] = strings.Replace(l[2], `"client":"app-1"`, `"client":"app-2"`, 1)
			return joinLines(l)
		}, 3, "entry modified"},
		{"timestamp changed", func(l []string) string {
			l[3] = strings.Replace(l[3], `T10:00:04`, `T09:00:04`, 1)
			return joinLines(l)
		}, 4, "entry modified"},
		{"entry deleted", func(l []string) string {
			return joinLines(append(append([]string{}, l[:2]...), l[3:]...))
		}, 3, "entry missing, duplicated or reordered"},
		{"entries swapped", func(l []string) string {
			l[1], l[2] = l[2], l[1]
			return joinLines(l)
		}, 2, "entry missing, duplicated or reordered"},
		{"entry duplicated", func(l []string) string {
			return joinLines(append(append(append([]string{}, l[:2]...), l[1]), l[2:]...))
		}, 3, "entry missing, duplicated or reordered"},
		{"first entry deleted", func(l []string) string { return joinLines(l[1:]) }, 1, "sequence number is 2, expected 1"},
		{"prev_hash changed", func(l []string) string {
			var e Entry
			_ = decodeStrict([]byte(l[2]), &e)
			l[2] = strings.Replace(l[2], e.PrevHash, strings.Repeat("0", 64), 1)
			return joinLines(l)
		}, 3, "chain broken"},
		{"whitespace added", func(l []string) string {
			l[1] = strings.Replace(l[1], `"seq":2,`, `"seq": 2,`, 1)
			return joinLines(l)
		}, 2, "not in canonical form"},
		{"keys reordered", func(l []string) string {
			l[1] = strings.Replace(l[1], `{"v":1,"seq":2,`, `{"seq":2,"v":1,`, 1)
			return joinLines(l)
		}, 2, "not in canonical form"},
		{"duplicate key", func(l []string) string {
			l[1] = strings.Replace(l[1], `{"v":1,`, `{"v":1,"v":1,`, 1)
			return joinLines(l)
		}, 2, "not in canonical form"},
		{"unknown field", func(l []string) string {
			l[1] = strings.Replace(l[1], `{"v":1,`, `{"v":1,"admin":true,`, 1)
			return joinLines(l)
		}, 2, "malformed JSON"},
		{"trailing data", func(l []string) string {
			l[1] += ` {}`
			return joinLines(l)
		}, 2, "trailing data"},
		{"blank line", func(l []string) string {
			return joinLines(append(append(append([]string{}, l[:2]...), ""), l[2:]...))
		}, 3, "malformed JSON"},
		{"CRLF line endings", func(l []string) string { return strings.Join(l, "\r\n") + "\r\n" }, 1, "carriage return"},
		{"last newline removed", func(l []string) string { return strings.Join(l, "\n") }, 6, "incomplete last line"},
		{"truncated mid-line", func(l []string) string { return joinLines(l[:5]) + l[5][:40] }, 6, "incomplete last line"},
		{"garbage line", func(l []string) string { return joinLines(l) + "not json\n" }, 7, "malformed JSON"},
		{"forged entry appended", func(l []string) string {
			forged := rewriteChain(t, []string{l[0]}, func(i int, e *Entry) { e.Seq = 7; e.Decision = "ALLOW" })
			return joinLines(l) + forged[0] + "\n"
		}, 7, "chain broken"},
		{"line too long", func(l []string) string { return joinLines(l) + strings.Repeat("x", maxLineBytes+10) + "\n" }, 7, "longer than"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			work := append([]string{}, lines...)
			mutated := tc.mutate(work)
			if mutated == joinLines(lines) {
				t.Fatal("test bug: the mutation changed nothing")
			}
			_, err := verifyStr(mutated, "", nil)
			if err == nil {
				t.Fatal("Verify accepted a tampered log")
			}
			wantVerifyError(t, err, tc.line, tc.contains)
		})
	}
}

func TestVerifyRejectsInvalidFieldValues(t *testing.T) {
	lines := readLines(t, build(t, 3))
	for name, mutate := range map[string]func(*Entry){
		"invalid decision": func(e *Entry) { e.Decision = "MAYBE" },
		"bad phase":        func(e *Entry) { e.Phase = "both" },
		"bad ts":           func(e *Entry) { e.TS = "yesterday" },
		"quote in client":  func(e *Entry) { e.Client = `a"b` },
		"newline in corr":  func(e *Entry) { e.CorrID = "a\nb" },
		"null rules":       func(e *Entry) { e.Rules = nil },
		"zero count":       func(e *Entry) { e.Entities = map[string]int{"email": 0} },
		"bad version":      func(e *Entry) { e.V = 2 },
	} {
		t.Run(name, func(t *testing.T) {
			// An attacker with no key rebuilds a consistent chain around the bad value;
			// the strict field checks still reject it.
			bad := rewriteChain(t, lines, func(i int, e *Entry) {
				if i == 1 {
					mutate(e)
				}
			})
			if _, err := verifyStr(joinLines(bad), "", nil); err == nil {
				t.Fatal("Verify accepted an invalid entry")
			}
		})
	}
}

func TestWhatWithoutCheckpointsCannotDetect(t *testing.T) {
	// These tests document a limit, they do not endorse it (ADR 0002): a
	// consistent rewrite, or removal of the newest entries, leaves a log that
	// verifies unless a signed checkpoint exists outside the host.
	lines := readLines(t, build(t, 6))

	rewritten := rewriteChain(t, lines, func(i int, e *Entry) {
		if i == 1 {
			e.Decision = "ALLOW"
			e.Rules, e.Entities = []string{}, map[string]int{}
		}
	})
	rep, err := verifyStr(joinLines(rewritten), "", nil)
	if err != nil {
		t.Fatalf("a consistent rewrite should verify without checkpoints: %v", err)
	}
	if rep.Unanchored != 6 {
		t.Errorf("report must say all %d entries are unanchored, got %d", 6, rep.Unanchored)
	}

	if _, err := verifyStr(joinLines(lines[:3]), "", nil); err != nil {
		t.Fatalf("tail truncation should verify without checkpoints: %v", err)
	}
}

func TestCheckpointsCloseThoseGaps(t *testing.T) {
	lines, cp := makeCheckpoints(t)

	rep := mustVerify(t, joinLines(lines), cp)
	if rep.Entries != 6 || rep.Checkpoints != 1 || rep.AnchoredSeq != 4 || rep.Unanchored != 2 || rep.KeyID != KeyID(testPub) {
		t.Errorf("report = %+v", rep)
	}

	t.Run("rewrite of an anchored entry", func(t *testing.T) {
		rewritten := rewriteChain(t, lines, func(i int, e *Entry) {
			if i == 1 {
				e.Decision = "ALLOW"
				e.Rules, e.Entities = []string{}, map[string]int{}
			}
		})
		_, err := verifyStr(joinLines(rewritten), cp, testPub)
		if err == nil {
			t.Fatal("consistent rewrite not detected despite the checkpoint")
		}
		wantVerifyError(t, err, 0, "does not match the signed checkpoint")
	})
	t.Run("truncation below the checkpoint", func(t *testing.T) {
		_, err := verifyStr(joinLines(lines[:3]), cp, testPub)
		if err == nil {
			t.Fatal("truncation not detected despite the checkpoint")
		}
		wantVerifyError(t, err, 0, "log truncated or replaced")
	})
	t.Run("log emptied", func(t *testing.T) {
		if _, err := verifyStr("", cp, testPub); err == nil {
			t.Fatal("emptied log not detected")
		}
	})
	t.Run("entries after the last checkpoint stay unprotected", func(t *testing.T) {
		// Documented limit: a rewrite or truncation that leaves the anchored
		// prefix intact is not detected, but the report says so.
		rewritten := rewriteChain(t, lines[:4], func(i int, e *Entry) {})
		rep, err := verifyStr(joinLines(rewritten), cp, testPub)
		if err != nil {
			t.Fatalf("removing only unanchored entries should verify: %v", err)
		}
		if rep.Entries != 4 || rep.Unanchored != 0 {
			t.Errorf("report = %+v", rep)
		}
	})
}

func TestCheckpointRejections(t *testing.T) {
	lines, cp := makeCheckpoints(t)
	cp = strings.TrimSuffix(cp, "\n")
	log := joinLines(lines)
	otherPub, otherPriv, _ := GenerateKey()

	var c Checkpoint
	if err := decodeStrict([]byte(cp), &c); err != nil {
		t.Fatal(err)
	}
	resign := func(mut func(*Checkpoint)) string {
		c2 := c
		mut(&c2)
		msg, _ := c2.message()
		c2.Sig = hex.EncodeToString(ed25519.Sign(testPriv, msg))
		b, _ := EncodeCheckpoint(c2)
		return string(b) + "\n"
	}
	noDomain := func() string {
		c2 := c
		c2.Sig = ""
		body, _ := encode(c2)
		c2.Sig = hex.EncodeToString(ed25519.Sign(testPriv, body)) // signed without the domain prefix
		b, _ := EncodeCheckpoint(c2)
		return string(b) + "\n"
	}()
	earlier, _ := SignCheckpoint(testPriv, 2, readHash(t, lines, 2), t0)
	earlierLine, _ := EncodeCheckpoint(earlier)
	conflict := resign(func(x *Checkpoint) { x.Hash = strings.Repeat("c", 64) })

	tests := []struct {
		name     string
		cp       string
		pub      ed25519.PublicKey
		contains string
	}{
		{"verified against another key", cp + "\n", otherPub, "signed by key"},
		{"hash altered", strings.Replace(cp, c.Hash, strings.Repeat("d", 64), 1) + "\n", testPub, "signature is invalid"},
		{"seq altered", strings.Replace(cp, `"seq":4`, `"seq":3`, 1) + "\n", testPub, "signature is invalid"},
		{"signature removed", strings.Replace(cp, `,"sig":"`+c.Sig+`"`, ``, 1) + "\n", testPub, "sig must be"},
		{"signature bit flipped", strings.Replace(cp, c.Sig, "0"+c.Sig[1:], 1) + "\n", testPub, "signature is invalid"},
		{"signed without domain prefix", noDomain, testPub, "signature is invalid"},
		{"whitespace added", strings.Replace(cp, `"seq":4`, `"seq": 4`, 1) + "\n", testPub, "canonical"},
		{"out of order", cp + "\n" + string(earlierLine) + "\n", testPub, "not in order"},
		{"same entry, different hash", cp + "\n" + conflict, testPub, "two different hashes"},
		{"garbage", "hello\n", testPub, "malformed JSON"},
		{"no final newline", cp, testPub, "incomplete last line"},
	}
	_ = otherPriv
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify(strings.NewReader(log), strings.NewReader(tc.cp), tc.pub)
			if err == nil {
				t.Fatal("Verify accepted a bad checkpoint file")
			}
			wantVerifyError(t, err, 0, tc.contains)
		})
	}
	if _, err := Verify(strings.NewReader(log), strings.NewReader(cp+"\n"), nil); err == nil {
		t.Error("Verify accepted checkpoints without a public key")
	}
	t.Run("a later checkpoint for the same head is fine", func(t *testing.T) {
		again := resign(func(x *Checkpoint) { x.TS = "2026-12-30T00:00:00.000Z" })
		rep, err := Verify(strings.NewReader(log), strings.NewReader(cp+"\n"+again), testPub)
		if err != nil || rep.Checkpoints != 2 {
			t.Fatalf("rep=%+v err=%v", rep, err)
		}
	})
}

func readHash(t *testing.T, lines []string, seq int) string {
	t.Helper()
	var e Entry
	if err := decodeStrict([]byte(lines[seq-1]), &e); err != nil {
		t.Fatal(err)
	}
	return e.Hash
}

func TestOpenExtendsAnExistingLog(t *testing.T) {
	path := build(t, 3)
	l, err := Open(path, Options{Clock: fakeClock(), NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	if seq, _ := l.Head(); seq != 3 {
		t.Fatalf("head seq = %d, want 3", seq)
	}
	for i := 4; i <= 5; i++ {
		if _, err := l.Append(rec(i)); err != nil {
			t.Fatal(err)
		}
	}
	l.Close()
	b, _ := os.ReadFile(path)
	if rep := mustVerify(t, string(b), ""); rep.Entries != 5 {
		t.Errorf("entries = %d, want 5", rep.Entries)
	}
}

func TestOpenRefusesADamagedLog(t *testing.T) {
	good := readLines(t, build(t, 3))
	cases := map[string]string{
		"modified entry": strings.Replace(joinLines(good), `"decision":"REDACT"`, `"decision":"ALLOW"`, 1),
		"deleted entry":  joinLines(good[1:]),
		"partial line":   joinLines(good) + good[0][:30],
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			if content == joinLines(good) {
				t.Fatal("test bug: the mutation changed nothing")
			}
			path := tmp(t, "audit.jsonl")
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if l, err := Open(path, Options{}); err == nil {
				l.Close()
				t.Fatal("Open extended a damaged log")
			}
			after, _ := os.ReadFile(path)
			if string(after) != content {
				t.Error("Open modified a damaged log")
			}
		})
	}
}

func TestAppendRejectsInvalidRecordsAndWritesNothing(t *testing.T) {
	path := tmp(t, "audit.jsonl")
	l, err := Open(path, Options{Clock: fakeClock(), NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := l.Append(rec(1)); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)

	long := strings.Repeat("a", 129)
	bad := map[string]func(*Record){
		"empty corr":          func(r *Record) { r.CorrID = "" },
		"newline in corr":     func(r *Record) { r.CorrID = "a\nb" },
		"quote in client":     func(r *Record) { r.Client = `a"b` },
		"backslash in route":  func(r *Record) { r.Route = `/a\b` },
		"space in client":     func(r *Record) { r.Client = "a b" },
		"non-ASCII client":    func(r *Record) { r.Client = "café" },
		"client too long":     func(r *Record) { r.Client = long },
		"bad phase":           func(r *Record) { r.Phase = "x" },
		"invalid decision":    func(r *Record) { r.Decision = policy.Decision(9) },
		"bad policy digest":   func(r *Record) { r.PolicyDigest = "XYZ" },
		"upper-case digest":   func(r *Record) { r.PolicyDigest = strings.Repeat("AB", 32) },
		"bad input mac":       func(r *Record) { r.InputMAC = "abc" },
		"bad rule id":         func(r *Record) { r.Rules = []string{"Has Space"} },
		"bad entity type":     func(r *Record) { r.Entities = map[string]int{"a b": 1} },
		"zero entity count":   func(r *Record) { r.Entities = map[string]int{"email": 0} },
		"negative count":      func(r *Record) { r.Entities = map[string]int{"email": -1} },
		"reason with newline": func(r *Record) { r.Reason = "a\nb" },
		"too many rules": func(r *Record) {
			r.Rules = make([]string, maxRules+1)
			for i := range r.Rules {
				r.Rules[i] = "r"
			}
		},
	}
	for name, mutate := range bad {
		t.Run(name, func(t *testing.T) {
			r := rec(2)
			mutate(&r)
			if _, err := l.Append(r); err == nil {
				t.Fatal("Append accepted an invalid record")
			}
			after, _ := os.ReadFile(path)
			if !bytes.Equal(before, after) {
				t.Fatal("a rejected record changed the log")
			}
		})
	}
	if e, err := l.Append(rec(2)); err != nil || e.Seq != 2 {
		t.Fatalf("log unusable after rejected records: seq=%d err=%v", e.Seq, err)
	}
}

func TestAppendDoesNotAliasCallerData(t *testing.T) {
	l, err := Open(tmp(t, "a.jsonl"), Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	r := rec(1) // a REDACT record: one rule, one entity type
	e, err := l.Append(r)
	if err != nil {
		t.Fatal(err)
	}
	r.Rules[0] = "changed"
	r.Entities["email"] = 99
	if e.Rules[0] != "pii-email" || e.Entities["email"] != 2 {
		t.Error("returned entry shares memory with the caller's record")
	}
}

func TestConcurrentAppends(t *testing.T) {
	path := tmp(t, "audit.jsonl")
	l, err := Open(path, Options{Clock: fakeClock(), NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 20; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				if _, err := l.Append(rec(g*100 + i)); err != nil {
					t.Error(err)
				}
			}
		}(g)
	}
	wg.Wait()
	l.Close()
	b, _ := os.ReadFile(path)
	if rep := mustVerify(t, string(b), ""); rep.Entries != 200 {
		t.Errorf("entries = %d, want 200", rep.Entries)
	}
}

func TestAfterAFailedWriteTheLogRefusesFurtherAppends(t *testing.T) {
	l, err := Open(tmp(t, "audit.jsonl"), Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(rec(1)); err != nil {
		t.Fatal(err)
	}
	l.f.Close() // simulate the disk going away
	if _, err := l.Append(rec(2)); err == nil {
		t.Fatal("Append succeeded on a closed file")
	}
	if _, err := l.Append(rec(3)); err == nil || !strings.Contains(err.Error(), "unusable") {
		t.Fatalf("second Append after failure: %v", err)
	}
	if seq, _ := l.Head(); seq != 1 {
		t.Errorf("head advanced to %d after a failed write", seq)
	}
}

func TestLogNeverContainsInputContent(t *testing.T) {
	secret := "alice@example.org card 4111111111111111"
	mac, err := Fingerprint(bytes.Repeat([]byte{1}, 32), []byte(secret))
	if err != nil {
		t.Fatal(err)
	}
	path := tmp(t, "audit.jsonl")
	l, _ := Open(path, Options{NoSync: true})
	r := rec(2)
	r.InputMAC = mac
	if _, err := l.Append(r); err != nil {
		t.Fatal(err)
	}
	l.Close()
	b, _ := os.ReadFile(path)
	for _, needle := range []string{"alice", "example.org", "4111"} {
		if bytes.Contains(b, []byte(needle)) {
			t.Errorf("log contains %q", needle)
		}
	}
}

func TestFingerprint(t *testing.T) {
	k1, k2 := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	a, _ := Fingerprint(k1, []byte("x"))
	b, _ := Fingerprint(k1, []byte("x"))
	c, _ := Fingerprint(k2, []byte("x"))
	d, _ := Fingerprint(k1, []byte("y"))
	if a != b || a == c || a == d || !isHex(a, 64) {
		t.Errorf("fingerprint properties violated: %s %s %s %s", a, b, c, d)
	}
	if _, err := Fingerprint([]byte("short"), []byte("x")); err == nil {
		t.Error("accepted a short key")
	}
}

func TestKeyPEMRoundTrip(t *testing.T) {
	pub, priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	privPEM, _ := EncodePrivateKeyPEM(priv)
	pubPEM, _ := EncodePublicKeyPEM(pub)
	gotPriv, err := ParsePrivateKeyPEM(privPEM)
	if err != nil || !gotPriv.Equal(priv) {
		t.Fatalf("private key round trip: %v", err)
	}
	gotPub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil || !gotPub.Equal(pub) {
		t.Fatalf("public key round trip: %v", err)
	}
	if _, err := ParsePrivateKeyPEM(pubPEM); err == nil {
		t.Error("parsed a public key as private")
	}
	if _, err := ParsePublicKeyPEM(privPEM); err == nil {
		t.Error("parsed a private key as public")
	}
	if _, err := ParsePublicKeyPEM([]byte("junk")); err == nil {
		t.Error("parsed junk")
	}
}

func TestCheckpointNeedsEntries(t *testing.T) {
	l, _ := Open(tmp(t, "a.jsonl"), Options{NoSync: true})
	defer l.Close()
	if _, err := l.Checkpoint(testPriv); err == nil {
		t.Error("checkpointed an empty log")
	}
	if _, err := SignCheckpoint(testPriv, 0, digest, t0); err == nil {
		t.Error("signed an invalid head")
	}
}

func TestReadHead(t *testing.T) {
	path := build(t, 4)
	seq, hash, err := ReadHead(path)
	if err != nil || seq != 4 || !isHex(hash, 64) {
		t.Fatalf("seq=%d hash=%q err=%v", seq, hash, err)
	}
	if _, _, err := ReadHead(tmp(t, "missing")); err == nil {
		t.Error("ReadHead accepted a missing file")
	}
}

func FuzzVerify(f *testing.F) {
	lines, cp := makeCheckpointsForFuzz()
	f.Add([]byte(joinLines(lines)), []byte(cp))
	f.Add([]byte(""), []byte(""))
	f.Add([]byte("{}\n"), []byte("{}\n"))
	f.Fuzz(func(t *testing.T, log, cp []byte) {
		rep, err := Verify(bytes.NewReader(log), bytes.NewReader(cp), testPub)
		if err != nil {
			if rep != nil {
				t.Fatal("report returned together with an error")
			}
			return
		}
		again, err2 := Verify(bytes.NewReader(log), bytes.NewReader(cp), testPub)
		if err2 != nil || *again != *rep {
			t.Fatalf("verification is not repeatable: %+v vs %+v (%v)", rep, again, err2)
		}
		if rep.Unanchored != rep.Entries-rep.AnchoredSeq {
			t.Fatalf("inconsistent report %+v", rep)
		}
	})
}

func makeCheckpointsForFuzz() ([]string, string) {
	dir, _ := os.MkdirTemp("", "fz")
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "a.jsonl")
	l, _ := Open(path, Options{Clock: fakeClock(), NoSync: true})
	for i := 1; i <= 3; i++ {
		_, _ = l.Append(rec(i))
	}
	c, _ := l.Checkpoint(testPriv)
	line, _ := EncodeCheckpoint(c)
	l.Close()
	b, _ := os.ReadFile(path)
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n"), string(line) + "\n"
}
