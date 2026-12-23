// Package engine evaluates read-only requests against explicit targets. The
// CLI and the MCP server share it, so both enforce the same limits.
package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/report"
)

// Every error the engine returns is static. None echoes caller input.
var (
	ErrLimits    = errors.New("invalid execution limits: concurrency 1-8, timeout up to 5m")
	ErrOperation = errors.New("operation denied, run: bornage ops")
	ErrFields    = errors.New("unknown or repeated field")
	ErrFilter    = errors.New("invalid filter, write 'field=value' in quotes, with one of = != < > <= >=")
	ErrOrder     = errors.New("< and > only work on numbers and dates")
	ErrType      = errors.New("unknown or repeated type")
	ErrSQL       = errors.New("unsupported SQL, only: SELECT columns FROM table [WHERE column = literal [AND ...]] [LIMIT n]")
	ErrTable     = errors.New("target has no Steampipe connection configured")
	ErrTrace     = errors.New("invalid trace request: one target, one resource ID, depth 1-6")
	ErrAudit     = errors.New("cannot write the audit log, refusing to run")

	ErrSnapshot       = errors.New("not a valid bornage snapshot file")
	ErrSnapshotTarget = errors.New("a snapshot covers exactly one target")
	ErrSnapshotScope  = errors.New("the snapshots cover different accounts or Regions")

	ErrWithin = errors.New("--within takes 0 to 3650 days")

	ErrFindings       = errors.New("not a file that exposed --save wrote")
	ErrFindingsTarget = errors.New("--save and --since take exactly one target")
	ErrFindingsScope  = errors.New("the saved file covers another account or Region")
	ErrFindingsTypes  = errors.New("--since checks the same types as the saved file, name none")
)

// NameError tells the caller which names would have worked. It carries
// catalog names only, never what the caller typed.
type NameError struct {
	Err   error
	Label string
	Names []string
}

func (e *NameError) Error() string {
	return e.Err.Error() + ". " + e.Label + ": " + strings.Join(e.Names, ", ")
}
func (e *NameError) Unwrap() error { return e.Err }

type Engine struct {
	cfg     *config.Config
	run     Runner
	caller  string // "cli" or "mcp", recorded in the audit log
	Workers int
	Timeout time.Duration
	slots   chan struct{} // one per running AWS CLI process
	now     func() time.Time
}

func New(cfg *config.Config, run Runner, caller string) *Engine {
	return &Engine{cfg: cfg, run: run, caller: caller, Workers: 8, Timeout: 30 * time.Second, now: time.Now}
}

func (e *Engine) limits() error {
	if e.Workers < 1 || e.Workers > 8 || e.Timeout <= 0 || e.Timeout > 5*time.Minute {
		return ErrLimits
	}
	e.slots = make(chan struct{}, e.Workers)
	return nil
}

func scope(t config.Target) *report.Scope {
	return &report.Scope{Target: t.Name, Account: t.Account, Region: t.Region}
}

// each runs fn for n items with at most `workers` at once.
func each(n, workers int, fn func(int)) {
	jobs := make(chan int, n)
	for i := range n {
		jobs <- i
	}
	close(jobs)
	var wg sync.WaitGroup
	for range min(n, workers) {
		wg.Go(func() {
			for i := range jobs {
				fn(i)
			}
		})
	}
	wg.Wait()
}

type Inventory struct {
	Operation string
	Fields    []string
	Where     []string // field, operator, value
	CountBy   string
}

// Inventory runs one catalog operation on each target through the AWS CLI.
func (e *Engine) Inventory(ctx context.Context, targets []config.Target, in Inventory) (report.Report, error) {
	r := read{op: catalog.Find(in.Operation)}
	if r.op == nil {
		return report.Report{}, ErrOperation
	}
	var ok bool
	unknown := &NameError{ErrFields, "Fields", names(r.op, func(*catalog.Field) bool { return true })}
	if r.fields, ok = r.op.Select(in.Fields, false); !ok {
		return report.Report{}, unknown
	}
	r.show = r.fields
	for _, w := range in.Where {
		if err := r.filter(w); err != nil {
			return report.Report{}, err
		}
	}
	if in.CountBy != "" {
		r.count = r.op.Field(in.CountBy)
		if r.count == nil || r.count == r.op.Key() || len(in.Fields) > 0 {
			return report.Report{}, unknown
		}
		r.require(r.count)
	}
	return e.fan(ctx, "aws "+r.op.Name(), "live", targets, r, 0)
}

// Query runs constrained SQL on each target through Steampipe.
func (e *Engine) Query(ctx context.Context, targets []config.Target, sql string) (report.Report, error) {
	r, limit, ok := parseSQL(sql)
	if !ok {
		return report.Report{}, ErrSQL
	}
	for _, t := range targets {
		if t.Connection == "" {
			return report.Report{}, ErrTable
		}
	}
	return e.fan(ctx, "query "+r.op.Table, "may_be_cached", targets, r, limit)
}

func (e *Engine) fan(ctx context.Context, name, freshness string, targets []config.Target, r read, limit int) (report.Report, error) {
	if err := e.limits(); err != nil {
		return report.Report{}, err
	}
	audit, err := e.audit(name, targets)
	if err != nil {
		return report.Report{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, e.Timeout)
	defer cancel()
	rep := report.Report{Operation: name, Freshness: freshness, Results: make([]report.Result, len(targets))}
	for _, c := range r.where {
		rep.Filter = append(rep.Filter, c.field.Name+c.op+c.text)
	}
	if r.count != nil {
		rep.CountBy = r.count.Name
	}
	each(len(targets), e.Workers, func(i int) {
		rep.Results[i] = e.one(ctx, targets[i], r, limit)
	})
	return rep, audit(rep)
}

func (e *Engine) one(ctx context.Context, t config.Target, r read, limit int) report.Result {
	res := report.Result{Scope: scope(t)}
	var rows []report.Record
	var more bool
	code := ""
	switch {
	case ctx.Err() != nil:
		code = "deadline_or_cancelled"
	case r.sql:
		rows, more, code = e.readSQL(ctx, t, r)
	default:
		if code = e.attest(ctx, t); code == "" {
			rows, more, code = e.readAWS(ctx, t, r)
		}
	}
	if code != "" {
		res.Error = problem(code)
		return res
	}
	res.Observed = len(rows)
	matched := rows[:0:0]
	for _, row := range rows {
		if r.match(row) {
			matched = append(matched, row)
		}
	}
	// SQL already filtered. A row that fails its own predicate is not trusted.
	if r.sql && len(matched) != len(rows) {
		return report.Result{Scope: scope(t), Error: problem("invalid_response")}
	}
	res.Matched = len(matched)
	if more {
		res.Truncated = []string{"source"}
	}
	if r.count != nil {
		res.Records = tally(matched, r.count.Name)
		return res
	}
	if limit > 0 && len(matched) > limit {
		matched = matched[:limit]
		res.Truncated = append(res.Truncated, "records")
	}
	for _, row := range matched {
		rec := make(report.Record, 0, len(r.show))
		for _, f := range r.show {
			rec = append(rec, report.Cell{Name: f.Name, Value: row.Get(f.Name)})
		}
		res.Records = append(res.Records, rec)
	}
	return res
}

// tally groups rows by one field, largest group first.
func tally(rows []report.Record, name string) []report.Record {
	type group struct {
		label string
		value any
		n     int
	}
	groups := map[string]*group{}
	add := func(label string, v any) {
		if groups[label] == nil {
			groups[label] = &group{label: label, value: v}
		}
		groups[label].n++
	}
	for _, row := range rows {
		switch v := row.Get(name).(type) {
		case []string: // one row counts once for each member
			for _, s := range v {
				add(s, s)
			}
		default:
			add(fmt.Sprint(v), v)
		}
	}
	list := make([]*group, 0, len(groups))
	for _, g := range groups {
		list = append(list, g)
	}
	slices.SortFunc(list, func(a, b *group) int {
		return cmp.Or(cmp.Compare(b.n, a.n), strings.Compare(a.label, b.label))
	})
	out := make([]report.Record, 0, len(list))
	for _, g := range list {
		out = append(out, report.Record{{Name: name, Value: g.value}, {Name: "count", Value: g.n}})
	}
	return out
}

// Targets lists the configured bindings. It starts no process.
func Targets(targets []config.Target) report.Report {
	res := report.Result{Observed: len(targets), Matched: len(targets)}
	for _, t := range targets {
		var conn any
		if t.Connection != "" {
			conn = t.Connection
		}
		res.Records = append(res.Records, report.Record{{Name: "target", Value: t.Name}, {Name: "account", Value: t.Account},
			{Name: "region", Value: t.Region}, {Name: "profile", Value: t.Profile}, {Name: "role", Value: t.Role}, {Name: "connection", Value: conn}})
	}
	return report.Report{Operation: "target list", Freshness: "local", Results: []report.Result{res}}
}

// Operations lists the catalog, one service of it, or the fields of one
// operation.
func Operations(name string) (report.Report, error) {
	res := report.Result{}
	if !strings.Contains(name, " ") {
		for i := range catalog.Ops {
			op := &catalog.Ops[i]
			if name != "" && name != op.Service {
				continue
			}
			var table any
			if op.Table != "" {
				table = op.Table
			}
			res.Records = append(res.Records, report.Record{{Name: "operation", Value: op.Name()}, {Name: "sql_table", Value: table}, {Name: "iam_action", Value: strings.Join(slices.Compact(op.Actions()), ", ")}})
		}
		if len(res.Records) == 0 {
			return report.Report{}, ErrOperation
		}
	} else {
		op := catalog.Find(name)
		if op == nil {
			return report.Report{}, ErrOperation
		}
		for i := range op.Fields {
			f := &op.Fields[i]
			var ref any
			if f.Ref != "" {
				ref = f.Ref
			}
			res.Records = append(res.Records, report.Record{{Name: "field", Value: f.Name}, {Name: "default", Value: f.Default},
				{Name: "sql", Value: f.SQL != ""}, {Name: "references", Value: ref}, {Name: "values", Value: append([]string{}, f.Enum...)}})
		}
	}
	res.Observed, res.Matched = len(res.Records), len(res.Records)
	return report.Report{Operation: "ops", Freshness: "local", Results: []report.Result{res}}, nil
}

// Doctor checks the local setup. With targets it also starts the AWS CLI to
// confirm the version and the identity behind each one.
func Doctor(ctx context.Context, e *Engine, cfgErr error, targets []config.Target) (report.Report, error) {
	local := report.Result{}
	check := func(name string, ok, required bool) {
		local.Records = append(local.Records, report.Record{{Name: "check", Value: name}, {Name: "ok", Value: ok}, {Name: "required", Value: required}})
		if !ok && required && local.Error == nil {
			code := "missing_tool"
			if name == "config" {
				code = "config_invalid"
			}
			local.Error = problem(code)
		}
	}
	check("config", cfgErr == nil, true)
	needSQL := false
	if e != nil {
		for _, t := range e.cfg.Targets {
			needSQL = needSQL || t.Connection != ""
		}
	}
	for _, tool := range []string{"aws", "steampipe"} {
		path, err := exec.LookPath(tool)
		check(tool, err == nil && filepath.IsAbs(path), tool == "aws" || needSQL)
	}
	rep := report.Report{Operation: "doctor", Freshness: "local"}
	if len(targets) > 0 {
		if err := e.limits(); err != nil {
			return rep, err
		}
		audit, err := e.audit("doctor --live", targets)
		if err != nil {
			return rep, err
		}
		rep.Freshness = "live"
		ctx, cancel := context.WithTimeout(ctx, e.Timeout)
		defer cancel()
		data, code := e.run(ctx, "aws", "--version")
		v2 := code == "" && strings.HasPrefix(string(data), "aws-cli/2.")
		check("aws_cli_v2", v2, true)
		if !v2 && code == "" {
			local.Error = problem("unsupported_tool")
		}
		live := make([]report.Result, len(targets))
		each(len(targets), e.Workers, func(i int) {
			res := report.Result{Scope: scope(targets[i]), Error: problem(e.attest(ctx, targets[i]))}
			res.Records = []report.Record{{{Name: "check", Value: "identity"}, {Name: "ok", Value: res.Error == nil}}}
			res.Observed, res.Matched = 1, 1
			live[i] = res
		})
		rep.Results = live
		if err := audit(rep); err != nil {
			return rep, err
		}
	}
	local.Observed, local.Matched = len(local.Records), len(local.Records)
	rep.Results = append([]report.Result{local}, rep.Results...)
	return rep, nil
}

// audit opens the log before any adapter starts and returns the function that
// appends the outcome. Entries carry scope, counts and codes, never records
// or filter values.
func (e *Engine) audit(operation string, targets []config.Target) (func(report.Report) error, error) {
	if e.cfg.AuditLog == "" {
		return func(report.Report) error { return nil }, nil
	}
	f, err := os.OpenFile(e.cfg.AuditLog, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, ErrAudit
	}
	started := time.Now()
	return func(r report.Report) error {
		type entry struct {
			Target   string `json:"target"`
			Account  string `json:"account"`
			Region   string `json:"region"`
			Observed int    `json:"observed"`
			Error    string `json:"error,omitempty"`
		}
		entries := make([]entry, 0, len(targets))
		for _, res := range r.Results {
			if res.Scope == nil {
				continue
			}
			item := entry{Target: res.Scope.Target, Account: res.Scope.Account, Region: res.Scope.Region, Observed: res.Observed}
			if res.Error != nil {
				item.Error = res.Error.Code
			}
			entries = append(entries, item)
		}
		line, err := json.Marshal(struct {
			Time      string  `json:"time"`
			Caller    string  `json:"caller"`
			PID       int     `json:"pid"`
			Operation string  `json:"operation"`
			Millis    int64   `json:"duration_ms"`
			Targets   []entry `json:"targets"`
		}{started.UTC().Format(time.RFC3339), e.caller, os.Getpid(), operation, time.Since(started).Milliseconds(), entries})
		if err != nil {
			f.Close()
			return ErrAudit
		}
		// One write per line keeps concurrent appends whole on local filesystems.
		_, err = f.Write(append(line, '\n'))
		if cerr := f.Close(); err != nil || cerr != nil {
			return ErrAudit
		}
		return nil
	}, nil
}
