package history

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.vicoworks.com/guard-rails/internal/core"
)

func blockDecision() *core.Decision {
	f := core.NewFinding("pii", "card", "pii.credit_card", core.SeverityHigh, 0.98765, "Credit card detected")
	f.Spans = []core.Span{{Field: "messages[0].content", Start: 8, End: 24, Excerpt: "4111…1111"}}
	f.Meta = map[string]string{"fingerprint": "fp_1"}
	return &core.Decision{
		TransactionID: "tx_1", Stage: core.StageInbound, Action: core.ActionBlock,
		Findings: []core.Finding{f}, Duration: 412 * time.Microsecond, PolicyVersion: "1.0.0",
		Runs: []core.GuardRun{
			{Guard: "pii", Action: core.ActionBlock, Duration: 96 * time.Microsecond, Findings: 1},
			{Guard: "topic", Skipped: true},
		},
	}
}

func TestRecordWritesOneRedactedLine(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, Options{})
	l.Record(&core.Transaction{ID: "tx_1", Tenant: "acme", Model: "gpt-5"}, blockDecision())

	if n := strings.Count(buf.String(), "\n"); n != 1 {
		t.Fatalf("want one line, got %d: %q", n, buf.String())
	}
	// Neither the excerpt nor the message may reach the file.
	for _, leak := range []string{"4111", "Credit card detected"} {
		if strings.Contains(buf.String(), leak) {
			t.Errorf("history carries %q: %s", leak, buf.String())
		}
	}
	var got []Entry
	if _, err := Read(&buf, func(e Entry) error { got = append(got, e); return nil }); err != nil {
		t.Fatal(err)
	}
	e := got[0]
	if e.Stage != "inbound" || e.Action != "block" || e.Category != "pii.credit_card" || e.Tenant != "acme" {
		t.Errorf("entry = %+v", e)
	}
	if e.DurationUS != 412 || e.Findings[0].Score != 0.988 || e.Findings[0].Start != 8 || e.Findings[0].Fingerprint != "fp_1" {
		t.Errorf("finding = %+v, duration %d", e.Findings[0], e.DurationUS)
	}
	if len(e.Guards) != 1 || e.Guards[0].Guard != "pii" {
		t.Errorf("skipped guards should be left out: %+v", e.Guards)
	}
}

func TestFindingsOnlySkipsCleanAllows(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, Options{FindingsOnly: true})
	l.Record(nil, &core.Decision{Stage: core.StageOutbound, Action: core.ActionAllow})
	if buf.Len() != 0 {
		t.Fatalf("clean allow recorded: %s", buf.String())
	}
	l.Record(nil, blockDecision())
	if buf.Len() == 0 {
		t.Fatal("block not recorded")
	}
}

func TestOpenAppendsAcrossRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), DefaultFile)
	for i := 0; i < 2; i++ {
		l, err := Open(path, Options{})
		if err != nil {
			t.Fatal(err)
		}
		l.Record(nil, blockDecision())
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), "\n"); n != 2 {
		t.Errorf("want 2 lines after reopening, got %d", n)
	}
}

func TestConcurrentRecordsStayWholeLines(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf, Options{})
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); l.Record(nil, blockDecision()) }()
	}
	wg.Wait()
	n := 0
	skipped, err := Read(&buf, func(Entry) error { n++; return nil })
	if err != nil || skipped != 0 || n != 50 {
		t.Errorf("read %d entries, skipped %d, err %v", n, skipped, err)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestCloseReportsAFailedWrite(t *testing.T) {
	l := New(failWriter{}, Options{})
	l.Record(nil, blockDecision())
	if err := l.Close(); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("Close = %v, want the write error", err)
	}
}

func TestNilLogIsANoOp(t *testing.T) {
	var l *Log
	l.Record(nil, blockDecision())
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestReadSkipsATornLastLine(t *testing.T) {
	var buf bytes.Buffer
	New(&buf, Options{}).Record(nil, blockDecision())
	buf.WriteString(`{"time":"2026-12-11T00:00:00Z","stage":"inbo`)
	n := 0
	skipped, err := Read(&buf, func(Entry) error { n++; return nil })
	if err != nil || n != 1 || skipped != 1 {
		t.Errorf("n=%d skipped=%d err=%v", n, skipped, err)
	}
}
