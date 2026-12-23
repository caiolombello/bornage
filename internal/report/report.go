// Package report defines the versioned output envelope and its budgets.
package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"
	"time"
)

const Schema = "bornage/v1"

// Cell keeps field order stable, which a Go map would not.
type Cell struct {
	Name  string
	Value any
}

type Record []Cell

func (r Record) Get(name string) any {
	for _, c := range r {
		if c.Name == name {
			return c.Value
		}
	}
	return nil
}

func (r Record) MarshalJSON() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, c := range r {
		if i > 0 {
			buf.WriteByte(',')
		}
		name, err := json.Marshal(c.Name)
		if err != nil {
			return nil, err
		}
		value, err := json.Marshal(c.Value)
		if err != nil {
			return nil, err
		}
		buf.Write(name)
		buf.WriteByte(':')
		buf.Write(value)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

type Scope struct {
	Target  string `json:"target"`
	Account string `json:"account"`
	Region  string `json:"region"`
}

// Cluster names the Kubernetes cluster a result comes from. A cluster that is
// linked to a target also has the scope of that target.
type Cluster struct {
	Name string `json:"name"`
}

type Problem struct {
	Code      string `json:"code"`
	Hint      string `json:"hint"`
	Retryable bool   `json:"retryable"`
}

// Source describes one upstream read inside a combined result such as trace.
type Source struct {
	Operation string   `json:"operation"`
	Observed  int      `json:"observed"`
	Truncated bool     `json:"truncated"`
	Error     *Problem `json:"error,omitempty"`
}

type Result struct {
	Scope     *Scope   `json:"scope,omitempty"`
	Cluster   *Cluster `json:"cluster,omitempty"`
	Error     *Problem `json:"error,omitempty"`
	Observed  int      `json:"observed"` // rows read and validated
	Matched   int      `json:"matched"`  // rows left after filters
	Returned  int      `json:"returned"` // records in this report
	Truncated []string `json:"truncated"`
	Reads     int      `json:"reads,omitempty"`   // upstream reads behind this result
	Sources   []Source `json:"sources,omitempty"` // the ones worth a look
	// NotChecked names resource types that unused could not judge.
	NotChecked []string `json:"not_checked,omitempty"`
	// MonthlyUSD adds up the priced records of unused, before any limit.
	MonthlyUSD *float64 `json:"monthly_usd,omitempty"`
	Note       string   `json:"note,omitempty"`
	ByType     []Record `json:"by_type,omitempty"` // counts before any limit
	Records    []Record `json:"records"`
}

// Compared holds when the two sides of a diff were read.
type Compared struct {
	Before string `json:"before"`
	After  string `json:"after"`
}

type Report struct {
	Schema    string    `json:"schema"`
	Operation string    `json:"operation"`
	Finished  string    `json:"finished_at"`
	Freshness string    `json:"freshness"`
	Filter    []string  `json:"filter,omitempty"`
	CountBy   string    `json:"count_by,omitempty"`
	Compared  *Compared `json:"compared,omitempty"`
	Partial   bool      `json:"partial"`
	Results   []Result  `json:"results"`
}

// Failed reports whether any scope or upstream source failed.
func (r Report) Failed() bool {
	for _, item := range r.Results {
		if item.Error != nil {
			return true
		}
		for _, s := range item.Sources {
			if s.Error != nil {
				return true
			}
		}
	}
	return false
}

type Options struct {
	Format string
	Limit  int
	Bytes  int
}

var (
	ErrOptions = errors.New("invalid output options, see --help for formats and ranges")
	ErrBudget  = errors.New("--bytes is too small to hold the report metadata")
)

func (o Options) Validate() error {
	switch o.Format {
	case "table", "compact", "json", "jsonl":
	default:
		return ErrOptions
	}
	if o.Limit < 1 || o.Limit > 1000 || o.Bytes < 1 || o.Bytes > 4<<20 {
		return ErrOptions
	}
	return nil
}

// Render applies the record and byte budgets. Scope, counts and errors always
// survive. Only a suffix of records is removed, so the retained prefix does
// not depend on which target finished first.
func Render(r Report, o Options) ([]byte, error) {
	if err := o.Validate(); err != nil {
		return nil, err
	}
	r.Schema = Schema
	r.Finished = time.Now().UTC().Format(time.RFC3339)
	source := r.Results
	total := 0
	for _, item := range source {
		total += len(item.Records)
	}
	limit := min(total, o.Limit)
	fit := func(count int) ([]byte, error) {
		r.Partial = false
		r.Results = make([]Result, len(source))
		budget := limit
		for i, item := range source {
			item.Truncated = append([]string{}, item.Truncated...)
			allowed := min(budget, len(item.Records))
			budget -= allowed
			keep := min(count, allowed)
			count -= keep
			if allowed < len(item.Records) && !slices.Contains(item.Truncated, "records") {
				item.Truncated = append(item.Truncated, "records")
			}
			if keep < allowed {
				item.Truncated = append(item.Truncated, "bytes")
			}
			item.Returned = keep
			item.Records = append([]Record{}, item.Records[:keep]...)
			if len(item.Truncated)+len(item.NotChecked) > 0 {
				r.Partial = true
			}
			r.Results[i] = item
		}
		r.Partial = r.Partial || r.Failed()
		return encode(r, o.Format)
	}
	best, err := fit(limit)
	if err != nil || len(best) <= o.Bytes {
		return best, err
	}
	best = nil
	for lo, hi := 0, limit-1; lo <= hi; {
		mid := (lo + hi) / 2
		data, err := fit(mid)
		if err != nil {
			return nil, err
		}
		if len(data) > o.Bytes {
			hi = mid - 1
		} else {
			best, lo = data, mid+1
		}
	}
	if best == nil {
		return nil, ErrBudget
	}
	return best, nil
}

func encode(r Report, format string) ([]byte, error) {
	if format == "table" {
		return table(r)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if format == "json" {
		enc.SetIndent("", "  ")
	}
	if format != "jsonl" {
		err := enc.Encode(r)
		return buf.Bytes(), err
	}
	for _, item := range r.Results {
		r.Results = []Result{item}
		if err := enc.Encode(r); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

func table(r Report) ([]byte, error) {
	var buf bytes.Buffer
	for i, item := range r.Results {
		if i > 0 {
			buf.WriteByte('\n')
		}
		if c := item.Cluster; c != nil {
			fmt.Fprintf(&buf, "▌ %s  cluster\n", c.Name)
		}
		if s := item.Scope; s != nil {
			fmt.Fprintf(&buf, "▌ %s  %s  %s\n", s.Target, s.Account, s.Region)
		}
		if len(item.Records) > 0 {
			w := tabwriter.NewWriter(&buf, 0, 0, 3, ' ', 0)
			var head []string
			for _, c := range item.Records[0] {
				head = append(head, strings.ToUpper(strings.ReplaceAll(c.Name, "_", " ")))
			}
			fmt.Fprintln(w, strings.Join(head, "\t"))
			for _, rec := range item.Records {
				var row []string
				for _, c := range rec {
					row = append(row, display(c.Value))
				}
				fmt.Fprintln(w, strings.Join(row, "\t"))
			}
			if err := w.Flush(); err != nil {
				return nil, err
			}
		}
		if (item.Scope != nil || item.Cluster != nil) && item.Error == nil {
			unit := "returned"
			if r.CountBy != "" {
				unit = "groups"
			}
			if r.Operation == "snapshot" {
				fmt.Fprintf(&buf, "  %d resources saved from %d operations\n", item.Observed, item.Reads)
			} else {
				fmt.Fprintf(&buf, "  %d %s, %d matched, %d observed\n", item.Returned, unit, item.Matched, item.Observed)
			}
		}
		for _, group := range item.ByType {
			var words []string
			for _, c := range group {
				words = append(words, display(c.Value))
			}
			fmt.Fprintf(&buf, "    %s\n", strings.Join(words, "  "))
		}
		if item.MonthlyUSD != nil {
			fmt.Fprintf(&buf, "  about $%.2f a month at list price\n", *item.MonthlyUSD)
		}
		if len(item.NotChecked) > 0 {
			fmt.Fprintf(&buf, "  ! not checked: %s\n", strings.Join(item.NotChecked, ", "))
		}
		if item.Note != "" {
			fmt.Fprintf(&buf, "  %s\n", item.Note)
		}
		for _, t := range item.Truncated {
			fmt.Fprintf(&buf, "  ! incomplete: %s\n", truncation[t])
		}
		for _, s := range item.Sources {
			if s.Error != nil {
				fmt.Fprintf(&buf, "  ! %s failed: %s, %s\n", s.Operation, s.Error.Code, s.Error.Hint)
			}
		}
		if item.Error != nil {
			fmt.Fprintf(&buf, "  ! %s: %s\n", item.Error.Code, item.Error.Hint)
		}
	}
	return buf.Bytes(), nil
}

var truncation = map[string]string{
	"source":  "the account has more items than one read returns, counts are lower bounds",
	"records": "more records matched than are listed here",
	"bytes":   "more records matched than --bytes allows",
}

func display(v any) string {
	switch v := v.(type) {
	case nil:
		return "-"
	case []string:
		if len(v) == 0 {
			return "-"
		}
		return strings.Join(v, ",")
	case float64:
		return fmt.Sprintf("%.2f", v)
	default:
		return fmt.Sprint(v)
	}
}
