package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"go.vicoworks.com/guard-rails/internal/history"
)

// runHistory reads guard-history.log and answers the questions asked of it:
// what did the engine stop, how often, and was anything degraded.
//
// It reads the file the library (Options.HistoryFile) and the gateway
// (GUARDRAILS_HISTORY_FILE) write. Both hold one JSON line per decision, so
// jq works on it too; this command is the version that needs nothing else.
func runHistory(args []string) error {
	fs := flag.NewFlagSet("history", flag.ContinueOnError)
	file := fs.String("file", history.DefaultFile, "history file to read")
	tail := fs.Int("tail", 20, "show the last N matching decisions (0: none)")
	stage := fs.String("stage", "", "only this stage (inbound|runtime|tool_result|outbound)")
	action := fs.String("action", "", "only this action (allow|flag|redact|block)")
	category := fs.String("category", "", "only decisions with a finding whose category starts with this")
	tenant := fs.String("tenant", "", "only this tenant")
	since := fs.Duration("since", 0, "only decisions newer than this, e.g. 1h or 30m")
	asJSON := fs.Bool("json", false, "print the matching entries as JSON lines instead of a report")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		*file = fs.Arg(0)
	}

	f, err := os.Open(*file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s does not exist: turn the history on with Options.HistoryFile (library) or GUARDRAILS_HISTORY_FILE (gateway)", *file)
		}
		return err
	}
	defer f.Close()

	var cutoff time.Time
	if *since > 0 {
		cutoff = time.Now().Add(-*since)
	}
	match := func(e history.Entry) bool {
		if *stage != "" && e.Stage != *stage {
			return false
		}
		if *action != "" && e.Action != *action {
			return false
		}
		if *tenant != "" && e.Tenant != *tenant {
			return false
		}
		if !cutoff.IsZero() && e.Time.Before(cutoff) {
			return false
		}
		if *category != "" {
			for _, fd := range e.Findings {
				if strings.HasPrefix(fd.Category, *category) {
					return true
				}
			}
			return false
		}
		return true
	}

	s := newHistorySummary(*tail)
	skipped, err := history.Read(f, func(e history.Entry) error {
		if !match(e) {
			return nil
		}
		if *asJSON {
			return writeJSONLine(os.Stdout, e)
		}
		s.add(e)
		return nil
	})
	if err != nil {
		return err
	}
	if !*asJSON {
		s.print(os.Stdout, *file)
	}
	if skipped > 0 {
		fmt.Fprintf(os.Stderr, "note: %d line(s) were not history entries and were skipped\n", skipped)
	}
	return nil
}

func writeJSONLine(w io.Writer, v any) error { return json.NewEncoder(w).Encode(v) }

type historySummary struct {
	total      int
	first      time.Time
	last       time.Time
	byStage    map[string]map[string]int // stage -> action -> count
	categories map[string]int
	degraded   int
	slowest    history.Entry
	recent     []history.Entry
	keep       int
}

func newHistorySummary(keep int) *historySummary {
	return &historySummary{byStage: map[string]map[string]int{}, categories: map[string]int{}, keep: keep}
}

func (s *historySummary) add(e history.Entry) {
	s.total++
	if s.first.IsZero() || e.Time.Before(s.first) {
		s.first = e.Time
	}
	if e.Time.After(s.last) {
		s.last = e.Time
	}
	if s.byStage[e.Stage] == nil {
		s.byStage[e.Stage] = map[string]int{}
	}
	s.byStage[e.Stage][e.Action]++
	seen := map[string]bool{}
	for _, f := range e.Findings {
		if !seen[f.Category] {
			seen[f.Category] = true
			s.categories[f.Category]++
		}
	}
	if e.Degraded {
		s.degraded++
	}
	if e.DurationUS > s.slowest.DurationUS {
		s.slowest = e
	}
	if s.keep > 0 {
		s.recent = append(s.recent, e)
		if len(s.recent) > s.keep {
			s.recent = s.recent[1:]
		}
	}
}

var historyActions = []string{"allow", "flag", "redact", "block"}

func (s *historySummary) print(w io.Writer, file string) {
	if s.total == 0 {
		fmt.Fprintf(w, "%s: no matching decisions\n", file)
		return
	}
	fmt.Fprintf(w, "%s: %d decisions, %s to %s\n\n", file, s.total,
		s.first.Local().Format("2006-01-02 15:04:05"), s.last.Local().Format("2006-01-02 15:04:05"))

	fmt.Fprintf(w, "  %-12s %7s %7s %7s %7s\n", "stage", "allow", "flag", "redact", "block")
	for _, st := range []string{"inbound", "runtime", "tool_result", "outbound"} {
		row, ok := s.byStage[st]
		if !ok {
			continue
		}
		fmt.Fprintf(w, "  %-12s", st)
		for _, a := range historyActions {
			fmt.Fprintf(w, " %7d", row[a])
		}
		fmt.Fprintln(w)
	}

	if len(s.categories) > 0 {
		type kv struct {
			k string
			v int
		}
		var cats []kv
		for k, v := range s.categories {
			cats = append(cats, kv{k, v})
		}
		sort.Slice(cats, func(i, j int) bool {
			if cats[i].v != cats[j].v {
				return cats[i].v > cats[j].v
			}
			return cats[i].k < cats[j].k
		})
		if len(cats) > 10 {
			cats = cats[:10]
		}
		fmt.Fprintln(w, "\n  top categories")
		for _, c := range cats {
			fmt.Fprintf(w, "    %-40s %d\n", c.k, c.v)
		}
	}

	fmt.Fprintf(w, "\n  slowest: %s %s %dµs\n", s.slowest.TransactionID, s.slowest.Stage, s.slowest.DurationUS)
	if s.degraded > 0 {
		fmt.Fprintf(w, "  degraded: %d decision(s) had a guard fail open or time out\n", s.degraded)
	}

	if len(s.recent) > 0 {
		fmt.Fprintf(w, "\n  last %d\n", len(s.recent))
		for _, e := range s.recent {
			cat := e.Category
			if cat == "" {
				cat = "-"
			}
			fmt.Fprintf(w, "    %s  %-6s %-11s %-34s %7dµs  %s\n", e.Time.Local().Format("01-02 15:04:05"),
				strings.ToUpper(e.Action), e.Stage, cat, e.DurationUS, e.TransactionID)
		}
	}
}
