package audit

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
)

// VerifyError describes the first problem found.
type VerifyError struct {
	Source string // "log" or "checkpoints"
	Line   int    // 1-based, 0 if not tied to a line
	Seq    uint64 // entry or checkpoint sequence number, 0 if unknown
	Msg    string
}

func (e *VerifyError) Error() string {
	where := e.Source
	if e.Line > 0 {
		where += fmt.Sprintf(" line %d", e.Line)
	}
	if e.Seq > 0 {
		where += fmt.Sprintf(" (seq %d)", e.Seq)
	}
	return where + ": " + e.Msg
}

// Report summarises a successful verification.
type Report struct {
	Entries     uint64 // entries in the log
	LastSeq     uint64
	LastHash    string
	Checkpoints int    // verified checkpoints
	AnchoredSeq uint64 // highest entry covered by a verified checkpoint
	Unanchored  uint64 // entries after AnchoredSeq: not protected against tail truncation or rewrite
	KeyID       string
}

// lines calls fn for each newline-terminated line, without the newline. A
// final line without a newline is an error: it is a partial write. Memory use
// is bounded by maxLineBytes per line, and small inputs allocate little.
func lines(r io.Reader, source string, fn func(n int, line []byte) *VerifyError) *VerifyError {
	br := bufio.NewReader(r)
	var buf []byte
	for n := 1; ; n++ {
		buf = buf[:0]
		var line []byte
	read:
		for {
			chunk, err := br.ReadSlice('\n')
			buf = append(buf, chunk...)
			if len(buf) > maxLineBytes+1 {
				return &VerifyError{Source: source, Line: n, Msg: fmt.Sprintf("line longer than %d bytes", maxLineBytes)}
			}
			switch {
			case err == nil:
				line = buf[:len(buf)-1]
				break read
			case errors.Is(err, bufio.ErrBufferFull):
				continue
			case errors.Is(err, io.EOF):
				if len(buf) > 0 {
					return &VerifyError{Source: source, Line: n, Msg: "incomplete last line (interrupted write, or the file was edited)"}
				}
				return nil
			default:
				return &VerifyError{Source: source, Line: n, Msg: err.Error()}
			}
		}
		if bytes.IndexByte(line, '\r') >= 0 {
			return &VerifyError{Source: source, Line: n, Msg: "carriage return found: the file must use LF line endings and must not be converted or edited"}
		}
		if verr := fn(n, line); verr != nil {
			return verr
		}
	}
}

type scanResult struct {
	n      uint64
	last   string
	atSeq  map[uint64]string // hashes of the requested sequence numbers
	lastTS string
}

// scanLog verifies the hash chain. It records the hash of every sequence
// number in wanted.
func scanLog(r io.Reader, wanted map[uint64]struct{}) (scanResult, *VerifyError) {
	res := scanResult{last: GenesisHash, atSeq: map[uint64]string{}}
	verr := lines(r, "log", func(n int, line []byte) *VerifyError {
		fail := func(seq uint64, format string, args ...any) *VerifyError {
			return &VerifyError{Source: "log", Line: n, Seq: seq, Msg: fmt.Sprintf(format, args...)}
		}
		var e Entry
		if err := decodeStrict(line, &e); err != nil {
			return fail(0, "%v", err)
		}
		if err := validateEntry(e); err != nil {
			return fail(e.Seq, "%v", err)
		}
		canon, err := encode(e)
		if err != nil || !bytes.Equal(canon, line) {
			return fail(e.Seq, "not in canonical form (do not edit or reformat the log)")
		}
		if e.Seq != res.n+1 {
			return fail(e.Seq, "sequence number is %d, expected %d (entry missing, duplicated or reordered)", e.Seq, res.n+1)
		}
		if e.PrevHash != res.last {
			return fail(e.Seq, "prev_hash does not match the previous entry (chain broken)")
		}
		want, err := entryHash(e)
		if err != nil || want != e.Hash {
			return fail(e.Seq, "hash does not match the entry content (entry modified)")
		}
		res.n, res.last, res.lastTS = e.Seq, e.Hash, e.TS
		if _, ok := wanted[e.Seq]; ok {
			res.atSeq[e.Seq] = e.Hash
		}
		return nil
	})
	return res, verr
}

// Verify checks the log and, if cp is not nil, its signed checkpoints.
//
// Without checkpoints it proves only internal consistency: any single change
// is detected, but someone who rewrites the whole log, or cuts off its end,
// leaves a log that still verifies. Checkpoints published outside the
// gateway host are what cover those cases; Report.Unanchored says how many
// entries lie beyond the last checkpoint.
func Verify(log io.Reader, cp io.Reader, pub ed25519.PublicKey) (*Report, error) {
	var cps []Checkpoint
	wanted := map[uint64]struct{}{}
	rep := &Report{}
	if cp != nil {
		if len(pub) != ed25519.PublicKeySize {
			return nil, errors.New("audit: a valid public key is required to verify checkpoints")
		}
		rep.KeyID = KeyID(pub)
		verr := lines(cp, "checkpoints", func(n int, line []byte) *VerifyError {
			c, err := verifyCheckpointLine(line, pub)
			if err != nil {
				return &VerifyError{Source: "checkpoints", Line: n, Seq: c.Seq, Msg: err.Error()}
			}
			if k := len(cps); k > 0 {
				prev := cps[k-1]
				if c.Seq < prev.Seq {
					return &VerifyError{Source: "checkpoints", Line: n, Seq: c.Seq, Msg: "checkpoints are not in order"}
				}
				if c.Seq == prev.Seq && c.Hash != prev.Hash {
					return &VerifyError{Source: "checkpoints", Line: n, Seq: c.Seq, Msg: "two different hashes for the same entry"}
				}
			}
			cps = append(cps, c)
			wanted[c.Seq] = struct{}{}
			return nil
		})
		if verr != nil {
			return nil, verr
		}
	}

	res, verr := scanLog(log, wanted)
	if verr != nil {
		return nil, verr
	}
	for _, c := range cps {
		if c.Seq > res.n {
			return nil, &VerifyError{Source: "checkpoints", Seq: c.Seq,
				Msg: fmt.Sprintf("checkpoint covers entry %d but the log ends at entry %d (log truncated or replaced)", c.Seq, res.n)}
		}
		if res.atSeq[c.Seq] != c.Hash {
			return nil, &VerifyError{Source: "checkpoints", Seq: c.Seq,
				Msg: fmt.Sprintf("entry %d does not match the signed checkpoint (log rewritten after the checkpoint was made)", c.Seq)}
		}
		rep.Checkpoints++
		rep.AnchoredSeq = c.Seq
	}
	rep.Entries, rep.LastSeq, rep.LastHash = res.n, res.n, res.last
	rep.Unanchored = res.n - rep.AnchoredSeq
	return rep, nil
}
