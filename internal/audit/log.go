package audit

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"
)

// Options configures a Log.
type Options struct {
	// Clock returns the current time. Defaults to time.Now.
	Clock func() time.Time
	// NoSync skips fsync after each append. Faster, but an entry reported as
	// written may be lost in a crash. Leave false in production.
	NoSync bool
}

// Log appends entries to a file. There must be a single writer process per
// file: two writers would fork the chain.
type Log struct {
	mu     sync.Mutex
	f      *os.File
	seq    uint64
	last   string
	clock  func() time.Time
	sync   bool
	broken error
}

// Open opens or creates the log at path. An existing log is verified from
// start to end first, and Open fails if it is damaged: the gateway must not
// extend a log that has already been tampered with or truncated mid-write.
func Open(path string, opts Options) (*Log, error) {
	// Not O_APPEND: on Windows that mode drops the general write right, which
	// can make fsync fail. The single-writer rule makes it unnecessary; we
	// position at the end ourselves after verifying the existing content.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	res, verr := scanLog(f, nil)
	if verr != nil {
		f.Close()
		return nil, fmt.Errorf("audit: refusing to open a damaged log: %w", verr)
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		f.Close()
		return nil, fmt.Errorf("audit: %w", err)
	}
	l := &Log{f: f, seq: res.n, last: res.last, clock: opts.Clock, sync: !opts.NoSync}
	if l.clock == nil {
		l.clock = time.Now
	}
	return l, nil
}

// Close closes the file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

// Head returns the sequence number and hash of the last entry.
func (l *Log) Head() (uint64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.seq, l.last
}

// Append validates r, writes it as the next entry, and returns it. The
// caller must treat an error as a reason to block the request (ADR 0001): a
// decision that was not recorded must not take effect.
//
// After a failed write the log refuses all further appends, because the file
// may now end with a partial line.
func (l *Log) Append(r Record) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.broken != nil {
		return Entry{}, l.broken
	}
	e, err := r.entry()
	if err != nil {
		return Entry{}, err
	}
	e.Seq = l.seq + 1
	e.TS = l.clock().UTC().Format(tsLayout)
	e.PrevHash = l.last
	if err := validateFields(e); err != nil {
		return Entry{}, err
	}
	if e.Hash, err = entryHash(e); err != nil {
		return Entry{}, err
	}
	line, err := encode(e)
	if err != nil {
		return Entry{}, err
	}
	line = append(line, '\n')
	if n, err := l.f.Write(line); err != nil || n != len(line) {
		l.broken = fmt.Errorf("audit: log unusable after failed write: %v", firstErr(err, errors.New("short write")))
		return Entry{}, l.broken
	}
	if l.sync {
		if err := l.f.Sync(); err != nil {
			l.broken = fmt.Errorf("audit: log unusable after failed sync: %w", err)
			return Entry{}, l.broken
		}
	}
	l.seq, l.last = e.Seq, e.Hash
	return e, nil
}

func firstErr(a, b error) error {
	if a != nil {
		return a
	}
	return b
}

// Checkpoint signs the current head of the log. Publish the result outside
// the gateway host; see Verify for what that protects against.
func (l *Log) Checkpoint(priv ed25519.PrivateKey) (Checkpoint, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seq == 0 {
		return Checkpoint{}, errors.New("audit: the log is empty, nothing to checkpoint")
	}
	return signCheckpoint(priv, l.seq, l.last, l.clock().UTC().Format(tsLayout))
}

// ReadHead verifies the log at path without opening it for writing and
// returns its head.
func ReadHead(path string) (seq uint64, hash string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", fmt.Errorf("audit: %w", err)
	}
	defer f.Close()
	res, verr := scanLog(f, nil)
	if verr != nil {
		return 0, "", verr
	}
	return res.n, res.last, nil
}

// SignCheckpoint signs a head obtained from ReadHead.
func SignCheckpoint(priv ed25519.PrivateKey, seq uint64, hash string, now time.Time) (Checkpoint, error) {
	if seq < 1 || !isHex(hash, 64) {
		return Checkpoint{}, errors.New("audit: invalid head")
	}
	return signCheckpoint(priv, seq, hash, now.UTC().Format(tsLayout))
}
