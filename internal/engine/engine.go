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

	ErrAbout = errors.New("name one image such as nginx:1.29, one digest, or one vulnerability such as CVE-2025-30204")

	ErrScan = errors.New("--scan on a target examines one image, name it")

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
	// ScanTimeout takes the place of Timeout when images are downloaded.
	ScanTimeout time.Duration
	slots       chan struct{} // one per running AWS CLI or kubectl process
	now         func() time.Time
}

func New(cfg *config.Config, run Runner, caller string) *Engine {
	return &Engine{cfg: cfg, run: run, caller: caller, Workers: 8, Timeout: 30 * time.Second, ScanTimeout: 5 * time.Minute, now: time.Now}
}

func (e *Engine) limits() error {
	if e.Workers < 1 || e.Workers > 8 || e.Timeout <= 0 || e.Timeout > 5*time.Minute || e.ScanTimeout <= 0 || e.ScanTimeout > 5*time.Minute {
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
	r, err := prepare(catalog.Find(in.Operation), in)
	if err != nil {
		return report.Report{}, err
	}
	return e.fan(ctx, "aws "+r.op.Name(), "live", len(targets), r, func(ctx context.Context, i int) report.Result {
		return e.one(ctx, targets[i], r, 0)
	})
}

// prepare validates a request before anything is started.
func prepare(op *catalog.Op, in Inventory) (read, error) {
	r := read{op: op}
	if r.op == nil {
		return r, ErrOperation
	}
	var ok bool
	unknown := &NameError{ErrFields, "Fields", names(r.op, func(*catalog.Field) bool { return true })}
	if r.fields, ok = r.op.Select(in.Fields, false); !ok {
		return r, unknown
	}
	r.show = r.fields
	for _, w := range in.Where {
		if err := r.filter(w); err != nil {
			return r, err
		}
	}
	if in.CountBy != "" {
		r.count = r.op.Field(in.CountBy)
		if r.count == nil || r.count == r.op.Key() || len(in.Fields) > 0 {
			return r, unknown
		}
		r.require(r.count)
	}
	return r, nil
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
	return e.fan(ctx, "query "+r.op.Table, "may_be_cached", len(targets), r, func(ctx context.Context, i int) report.Result {
		return e.one(ctx, targets[i], r, limit)
	})
}

func (e *Engine) fan(ctx context.Context, name, freshness string, n int, r read, one func(context.Context, int) report.Result) (report.Report, error) {
	if err := e.limits(); err != nil {
		return report.Report{}, err
	}
	audit, err := e.audit(name)
	if err != nil {
		return report.Report{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, e.Timeout)
	defer cancel()
	rep := report.Report{Operation: name, Freshness: freshness, Results: make([]report.Result, n)}
	for _, c := range r.where {
		rep.Filter = append(rep.Filter, c.field.Name+c.op+c.text)
	}
	if r.count != nil {
		rep.CountBy = r.count.Name
	}
	each(n, e.Workers, func(i int) { rep.Results[i] = one(ctx, i) })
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
	return shape(res, rows, more, r, limit)
}

// shape filters, counts and projects the rows that were read.
func shape(res report.Result, rows []report.Record, more bool, r read, limit int) report.Result {
	res.Observed = len(rows)
	matched := rows[:0:0]
	for _, row := range rows {
		if r.match(row) {
			matched = append(matched, row)
		}
	}
	// SQL already filtered. A row that fails its own predicate is not trusted.
	if r.sql && len(matched) != len(rows) {
		return report.Result{Scope: res.Scope, Error: problem("invalid_response")}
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

// Clusters does the same for clusters. The caller sees both in one report.
func Clusters(clusters []config.Cluster) report.Result {
	res := report.Result{Observed: len(clusters), Matched: len(clusters)}
	for _, k := range clusters {
		var target, eks any
		if k.Target != "" {
			target = k.Target
		}
		if k.EKSCluster != "" {
			eks = k.EKSCluster
		}
		res.Records = append(res.Records, report.Record{{Name: "cluster", Value: k.Name}, {Name: "context", Value: k.Context}, {Name: "uid", Value: k.UID},
			{Name: "target", Value: target}, {Name: "eks_cluster", Value: eks}})
	}
	return res
}

// Operations lists the catalog, one service of it, or the fields of one
// operation. The kinds of a cluster are the service "kube".
func Operations(name string) (report.Report, error) {
	res := report.Result{}
	if name == "kube" {
		for i := range catalog.Kube {
			op := &catalog.Kube[i]
			res.Records = append(res.Records, report.Record{{Name: "operation", Value: op.Name()}, {Name: "api_group", Value: cmp.Or(op.Kube.Group, "core")}, {Name: "verb", Value: "list"}})
		}
	} else if !strings.Contains(name, " ") {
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
		op := cmp.Or(catalog.Find(name), catalog.FindKube(name))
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
// confirm the version and the identity behind each one, and with clusters
// kubectl to confirm that each context leads where the config says.
func Doctor(ctx context.Context, e *Engine, cfgErr error, targets []config.Target, clusters []config.Cluster) (report.Report, error) {
	local := report.Result{}
	check := func(name string, ok, required bool) {
		local.Records = append(local.Records, report.Record{{Name: "check", Value: name}, {Name: "ok", Value: ok}, {Name: "required", Value: required}})
		if !ok && required && local.Error == nil {
			if name == "config" {
				// The code stays the same for every cause, the hint tells them apart.
				local.Error = problem("config_invalid")
				local.Error.Hint = cfgErr.Error()
				return
			}
			local.Error = problem("missing_tool")
		}
	}
	check("config", cfgErr == nil, true)
	needSQL, needAWS, needKube := false, true, false
	if e != nil {
		needAWS, needKube = len(e.cfg.Targets) > 0, len(e.cfg.Clusters) > 0
		for _, t := range e.cfg.Targets {
			needSQL = needSQL || t.Connection != ""
		}
	}
	for _, tool := range []struct {
		name     string
		required bool
	}{{"aws", needAWS}, {"steampipe", needSQL}, {"kubectl", needKube}, {"trivy", false}} {
		if (tool.name == "kubectl" || tool.name == "trivy") && !needKube {
			continue
		}
		path, err := exec.LookPath(tool.name)
		check(tool.name, err == nil && filepath.IsAbs(path), tool.required)
	}
	rep := report.Report{Operation: "doctor", Freshness: "local"}
	if len(targets)+len(clusters) > 0 {
		if err := e.limits(); err != nil {
			return rep, err
		}
		audit, err := e.audit("doctor --live")
		if err != nil {
			return rep, err
		}
		rep.Freshness = "live"
		ctx, cancel := context.WithTimeout(ctx, e.Timeout)
		defer cancel()
		if len(targets) > 0 {
			data, code := e.run(ctx, "aws", "--version")
			v2 := code == "" && strings.HasPrefix(string(data), "aws-cli/2.")
			check("aws_cli_v2", v2, true)
			if !v2 && code == "" {
				local.Error = problem("unsupported_tool")
			}
		}
		live := make([]report.Result, len(targets)+len(clusters))
		each(len(live), e.Workers, func(i int) {
			var res report.Result
			if i < len(targets) {
				res = report.Result{Scope: scope(targets[i]), Error: problem(e.attest(ctx, targets[i]))}
			} else {
				res = clusterResult(clusters[i-len(targets)])
				res.Error = problem(e.attestCluster(ctx, clusters[i-len(targets)]))
			}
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
func (e *Engine) audit(operation string) (func(report.Report) error, error) {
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
			Target   string `json:"target,omitempty"`
			Account  string `json:"account,omitempty"`
			Region   string `json:"region,omitempty"`
			Cluster  string `json:"cluster,omitempty"`
			Observed int    `json:"observed"`
			Error    string `json:"error,omitempty"`
		}
		entries := make([]entry, 0, len(r.Results))
		for _, res := range r.Results {
			if res.Scope == nil && res.Cluster == nil {
				continue
			}
			item := entry{Observed: res.Observed}
			if s := res.Scope; s != nil {
				item.Target, item.Account, item.Region = s.Target, s.Account, s.Region
			}
			if res.Cluster != nil {
				item.Cluster = res.Cluster.Name
			}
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
