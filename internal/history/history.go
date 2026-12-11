// Package history writes guard-history.log: one JSON line per stage decision,
// appended as it happens, so what the engine decided can be checked after the
// fact with grep, jq or `grctl history`, with nothing else running.
//
// It is optional and off by default. The library turns it on with
// Options.HistoryFile, the gateway with GUARDRAILS_HISTORY_FILE.
//
// It follows the audit log's rule: an entry records stages, actions,
// categories, scores, offsets and guard names, never the text that matched.
// A history file that held the card numbers it caught would be the breach it
// was written to explain. Finding messages are left out for the same reason:
// some guards quote part of an argument in them.
package history

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"go.vicoworks.com/guard-rails/internal/core"
)

// DefaultFile is the conventional name of the history file.
const DefaultFile = "guard-history.log"

// Entry is one line of the history file.
type Entry struct {
	Time          time.Time `json:"time"`
	TransactionID string    `json:"transaction_id"`
	Tenant        string    `json:"tenant,omitempty"`
	Model         string    `json:"model,omitempty"`
	Stage         string    `json:"stage"`
	Action        string    `json:"action"`
	// Category is the top finding's category: what a reader scanning the file
	// wants to know first about a block or a redaction.
	Category      string    `json:"category,omitempty"`
	DurationUS    int64     `json:"duration_us"`
	PolicyVersion string    `json:"policy_version,omitempty"`
	Degraded      bool      `json:"degraded,omitempty"`
	Redactions    int       `json:"redactions,omitempty"`
	Findings      []Finding `json:"findings,omitempty"`
	Guards        []Run     `json:"guards,omitempty"`
}

// Finding is the redacted projection of a core.Finding.
type Finding struct {
	Guard       string  `json:"guard"`
	Rule        string  `json:"rule,omitempty"`
	Category    string  `json:"category"`
	Severity    string  `json:"severity"`
	Score       float64 `json:"score"`
	Field       string  `json:"field,omitempty"`
	Start       int     `json:"start,omitempty"`
	End         int     `json:"end,omitempty"`
	Fingerprint string  `json:"fingerprint,omitempty"`
}

// Run is one guard's part in a decision.
type Run struct {
	Guard      string `json:"guard"`
	Action     string `json:"action"`
	DurationUS int64  `json:"duration_us"`
	Findings   int    `json:"findings,omitempty"`
	TimedOut   bool   `json:"timed_out,omitempty"`
	Error      string `json:"error,omitempty"`
}

// Options configures a Log.
type Options struct {
	// FindingsOnly leaves out decisions that allowed the payload with nothing
	// found. Most traffic is clean, so this is what keeps a busy service's file
	// small; leave it off while checking that the engine sees the traffic.
	FindingsOnly bool
}

// Log appends entries to a writer. It is safe for concurrent use, and its
// methods do nothing on a nil *Log, so callers need no "is history on" check.
type Log struct {
	opts Options

	mu     sync.Mutex
	w      io.Writer
	closer io.Closer
	err    error // the first write error, reported by Close
}

// Open appends to the file at path, creating it (mode 0600) if needed.
// Appending, never truncating, means a restart continues the same history,
// and an external rotator that truncates in place keeps working.
func Open(path string, opts Options) (*Log, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("history: %w", err)
	}
	return &Log{opts: opts, w: f, closer: f}, nil
}

// New writes to w, which the caller keeps ownership of: Close does not close
// it. Use it for os.Stdout or a rotating writer.
func New(w io.Writer, opts Options) *Log {
	return &Log{opts: opts, w: w}
}

// Record appends one decision. A write failure does not fail the request
// being checked: it is kept, and Close returns it.
func (l *Log) Record(tx *core.Transaction, d *core.Decision) {
	if l == nil || d == nil {
		return
	}
	if l.opts.FindingsOnly && d.Action == core.ActionAllow && len(d.Findings) == 0 {
		return
	}
	line, err := json.Marshal(entryOf(tx, d))
	if err != nil {
		l.fail(err)
		return
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	// One Write per entry: with O_APPEND, lines from concurrent processes
	// sharing the file interleave whole rather than mid-line.
	if _, err := l.w.Write(line); err != nil && l.err == nil {
		l.err = err
	}
}

func (l *Log) fail(err error) {
	l.mu.Lock()
	if l.err == nil {
		l.err = err
	}
	l.mu.Unlock()
}

// Close closes the file Open opened, and returns the first error any write
// met, so a history that silently stopped is noticed at shutdown.
func (l *Log) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var cerr error
	if l.closer != nil {
		cerr = l.closer.Close()
		l.closer = nil
	}
	if l.err != nil {
		return fmt.Errorf("history: write: %w", l.err)
	}
	return cerr
}

func entryOf(tx *core.Transaction, d *core.Decision) Entry {
	e := Entry{
		Time:          time.Now().UTC(),
		TransactionID: d.TransactionID,
		Stage:         string(d.Stage),
		Action:        string(d.Action),
		DurationUS:    d.Duration.Microseconds(),
		PolicyVersion: d.PolicyVersion,
		Degraded:      d.Degraded,
		Redactions:    len(d.Mutations),
	}
	if e.Action == "" {
		e.Action = string(core.ActionAllow)
	}
	if tx != nil {
		e.Tenant, e.Model = tx.Tenant, tx.Model
		if e.TransactionID == "" {
			e.TransactionID = tx.ID
		}
	}
	if f, ok := d.TopFinding(); ok {
		e.Category = f.Category
	}
	for _, f := range d.Findings {
		hf := Finding{
			Guard: f.Guard, Rule: f.Rule, Category: f.Category,
			Severity: f.SeverityName, Score: round3(f.Score),
			Fingerprint: f.Meta["fingerprint"],
		}
		if len(f.Spans) > 0 {
			// Offsets, not excerpts: they locate the match in a request the
			// reader already holds, without the file carrying a copy of it.
			hf.Field, hf.Start, hf.End = f.Spans[0].Field, f.Spans[0].Start, f.Spans[0].End
		}
		e.Findings = append(e.Findings, hf)
	}
	for _, r := range d.Runs {
		if r.Skipped {
			continue
		}
		a := string(r.Action)
		if a == "" {
			a = string(core.ActionAllow)
		}
		e.Guards = append(e.Guards, Run{Guard: r.Guard, Action: a, DurationUS: r.Duration.Microseconds(),
			Findings: r.Findings, TimedOut: r.TimedOut, Error: r.Error})
	}
	return e
}

func round3(f float64) float64 { return float64(int(f*1000+0.5)) / 1000 }

// Read calls fn for each entry in r, in file order. A line that is not an
// entry (a partial last line from a crash, say) is skipped rather than ending
// the read; the count of skipped lines is returned.
func Read(r io.Reader, fn func(Entry) error) (skipped int, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		raw := sc.Bytes()
		if len(raw) == 0 {
			continue
		}
		var e Entry
		if json.Unmarshal(raw, &e) != nil || e.Stage == "" {
			skipped++
			continue
		}
		if err := fn(e); err != nil {
			if errors.Is(err, ErrStop) {
				return skipped, nil
			}
			return skipped, err
		}
	}
	return skipped, sc.Err()
}

// ErrStop ends Read early without an error.
var ErrStop = errors.New("history: stop")
