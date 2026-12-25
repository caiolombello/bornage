package engine

import (
	"context"
	"encoding/json"
	"io"
	"reflect"
	"regexp"
	"slices"
	"time"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/report"
)

const (
	snapshotSchema = "bornage-snapshot/v1"
	snapshotSize   = 256 << 20
)

// Snapshot is one target at one moment. It holds catalog fields only, the
// same values bornage prints.
type Snapshot struct {
	Schema     string         `json:"schema"`
	Taken      string         `json:"taken_at"`
	Scope      report.Scope   `json:"scope"`
	Operations []snapshotRead `json:"operations"`
}

type snapshotRead struct {
	Operation string          `json:"operation"`
	Truncated bool            `json:"truncated"`
	Error     string          `json:"error,omitempty"`
	Records   []report.Record `json:"records"`
}

// readAll runs several operations against one attested target.
func (e *Engine) readAll(ctx context.Context, t config.Target, ops []*catalog.Op, fields func(*catalog.Op) []*catalog.Field) ([][]report.Record, []report.Source) {
	reads, shared := make([]read, len(ops)), &lists{}
	for i, op := range ops {
		reads[i] = read{op: op, fields: fields(op), lists: shared}
	}
	return e.readEach(ctx, t, reads)
}

func (e *Engine) readEach(ctx context.Context, t config.Target, reads []read) ([][]report.Record, []report.Source) {
	rows := make([][]report.Record, len(reads))
	sources := make([]report.Source, len(reads))
	each(len(reads), e.Workers, func(i int) {
		s := report.Source{Operation: reads[i].op.Name()}
		code := "deadline_or_cancelled"
		if ctx.Err() == nil {
			rows[i], s.Truncated, code = e.readAWS(ctx, t, reads[i])
		}
		s.Observed, s.Error = len(rows[i]), problem(code)
		sources[i] = s
	})
	return rows, sources
}

func allFields(op *catalog.Op) []*catalog.Field {
	fields, _ := op.Select([]string{"*"}, false)
	return fields
}

// Snapshot reads the named operations from one target, or the whole catalog
// except what needs a call for each bucket, function or snapshot.
// The snapshot is nil when the identity did not match.
func (e *Engine) Snapshot(ctx context.Context, targets []config.Target, operations []string) (*Snapshot, report.Report, error) {
	var ops []*catalog.Op
	for _, name := range operations {
		op := catalog.Find(name)
		if op == nil || slices.Contains(ops, op) {
			return nil, report.Report{}, ErrOperation
		}
		ops = append(ops, op)
	}
	if len(ops) == 0 {
		for i := range catalog.Ops {
			if !catalog.Ops[i].OnRequest {
				ops = append(ops, &catalog.Ops[i])
			}
		}
	}
	if len(targets) != 1 {
		return nil, report.Report{}, ErrSnapshotTarget
	}
	if err := e.limits(); err != nil {
		return nil, report.Report{}, err
	}
	t := targets[0]
	audit, err := e.audit("snapshot")
	if err != nil {
		return nil, report.Report{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, e.Timeout)
	defer cancel()
	res := report.Result{Scope: scope(t)}
	rep := report.Report{Operation: "snapshot", Freshness: "live"}
	snap := &Snapshot{Schema: snapshotSchema, Taken: time.Now().UTC().Format(time.RFC3339), Scope: *res.Scope}
	if code := e.attest(ctx, t); code != "" {
		res.Error, snap = problem(code), nil
	} else {
		res.Reads = len(ops)
		var rows [][]report.Record
		rows, res.Sources = e.readAll(ctx, t, ops, allFields)
		snap.Operations = saved(rows, res.Sources)
		for _, s := range res.Sources {
			if s.Truncated {
				res.Truncated = []string{"source"}
			}
			res.Observed += s.Observed
		}
	}
	rep.Results = []report.Result{res}
	return snap, rep, audit(rep)
}

// saved puts what was read in the form of a snapshot.
func saved(rows [][]report.Record, sources []report.Source) []snapshotRead {
	var out []snapshotRead
	for i, s := range sources {
		part := snapshotRead{Operation: s.Operation, Truncated: s.Truncated, Records: append([]report.Record{}, rows[i]...)}
		if s.Error != nil {
			part.Error = s.Error.Code
		}
		out = append(out, part)
	}
	return out
}

var (
	snapshotAccount = regexp.MustCompile(`^[0-9]{12}$`)
	snapshotLabel   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	snapshotError   = regexp.MustCompile(`^[a-z_]{0,40}$`)
)

func validScope(s report.Scope) bool {
	return snapshotAccount.MatchString(s.Account) && snapshotLabel.MatchString(s.Region) && snapshotLabel.MatchString(s.Target)
}

// ReadSnapshot validates a saved snapshot as strictly as an adapter reply. A
// file can be edited, and its values end up in a terminal or a model.
func ReadSnapshot(in io.Reader) (*Snapshot, error) {
	data, err := io.ReadAll(io.LimitReader(in, snapshotSize+1))
	if err != nil || len(data) > snapshotSize {
		return nil, ErrSnapshot
	}
	var raw struct {
		Schema     string       `json:"schema"`
		Taken      string       `json:"taken_at"`
		Scope      report.Scope `json:"scope"`
		Operations []struct {
			Operation string           `json:"operation"`
			Truncated bool             `json:"truncated"`
			Error     string           `json:"error"`
			Records   []map[string]any `json:"records"`
		} `json:"operations"`
	}
	if !decode(data, &raw) || raw.Schema != snapshotSchema || !validScope(raw.Scope) {
		return nil, ErrSnapshot
	}
	taken, err := time.Parse(time.RFC3339, raw.Taken)
	if err != nil {
		return nil, ErrSnapshot
	}
	snap := &Snapshot{Schema: raw.Schema, Taken: taken.UTC().Format(time.RFC3339), Scope: raw.Scope}
	for _, part := range raw.Operations {
		op := catalog.Find(part.Operation)
		if op == nil { // written by a version that reads more
			continue
		}
		if snap.find(part.Operation) != nil || !snapshotError.MatchString(part.Error) || len(part.Records) > sourceLimit {
			return nil, ErrSnapshot
		}
		var fields []*catalog.Field
		for _, f := range allFields(op) { // a file from another version may lack some
			if len(part.Records) == 0 {
				break
			}
			if _, ok := part.Records[0][f.Name]; ok {
				fields = append(fields, f)
			}
		}
		if len(part.Records) > 0 && (len(fields) == 0 || fields[0] != op.Key()) {
			return nil, ErrSnapshot
		}
		rows, ok := validate(part.Records, read{op: op, fields: fields})
		if !ok {
			return nil, ErrSnapshot
		}
		snap.Operations = append(snap.Operations, snapshotRead{part.Operation, part.Truncated, part.Error, rows})
	}
	return snap, nil
}

func (s *Snapshot) find(operation string) *snapshotRead {
	for i := range s.Operations {
		if s.Operations[i].Operation == operation {
			return &s.Operations[i]
		}
	}
	return nil
}

// Covers reports whether a target reads the account and Region of s.
func (s *Snapshot) Covers(t config.Target) bool {
	return s.Scope.Account == t.Account && s.Scope.Region == t.Region
}

// Names lists the operations a snapshot covers, to repeat them live.
func (s *Snapshot) Names() []string {
	var names []string
	for _, part := range s.Operations {
		names = append(names, part.Operation)
	}
	return names
}

// Diff compares two snapshots of one account and Region. Added and removed
// are only claimed when both lists are complete.
func Diff(before, after *Snapshot) (report.Report, error) {
	if before.Scope.Account != after.Scope.Account || before.Scope.Region != after.Scope.Region {
		return report.Report{}, ErrSnapshotScope
	}
	res := report.Result{Scope: &after.Scope}
	for i := range catalog.Ops {
		op := &catalog.Ops[i]
		a, b := before.find(op.Name()), after.find(op.Name())
		if a == nil && b == nil {
			continue
		}
		src := report.Source{Operation: op.Name()}
		switch {
		case a == nil || b == nil:
			src.Error = problem("not_compared")
		case a.Error != "" || b.Error != "":
			code := a.Error
			if b.Error != "" {
				code = b.Error
			}
			src.Error = problem(code)
		default:
			src.Observed, src.Truncated = len(a.Records)+len(b.Records), a.Truncated || b.Truncated
			records, complete := changes(op, a.Records, b.Records, src.Truncated)
			if !complete {
				src.Error = problem("not_compared")
			}
			res.Records = append(res.Records, records...)
		}
		if src.Truncated {
			res.Truncated = []string{"source"}
		}
		res.Observed += src.Observed
		res.Sources = append(res.Sources, src)
	}
	res.Matched, res.Reads = len(res.Records), len(res.Sources)
	res.Sources = notable(res.Sources)
	return report.Report{Operation: "diff", Freshness: "local", Compared: &report.Compared{Before: before.Taken, After: after.Taken},
		Results: []report.Result{res}}, nil
}

// changes walks two lists sorted by key. It reports false when a row could
// not be told apart, because its name was withheld.
func changes(op *catalog.Op, before, after []report.Record, truncated bool) ([]report.Record, bool) {
	key := op.Key().Name
	complete := true
	index := func(rows []report.Record) (map[string]report.Record, []string) {
		byKey, order := map[string]report.Record{}, []string{}
		for _, row := range rows {
			id := row.Get(key).(string)
			if _, repeated := byKey[id]; repeated || id == catalog.Withheld {
				complete = false
				continue
			}
			byKey[id] = row
			order = append(order, id)
		}
		return byKey, order
	}
	old, ids := index(before)
	current, more := index(after)
	ids = append(ids, more...)
	slices.Sort(ids)
	var out []report.Record
	add := func(change, id string, field, was, is any) {
		out = append(out, report.Record{{Name: "change", Value: change}, {Name: "type", Value: op.Node}, {Name: "id", Value: id},
			{Name: "field", Value: field}, {Name: "before", Value: was}, {Name: "after", Value: is}})
	}
	for _, id := range slices.Compact(ids) {
		was, existed := old[id]
		is, exists := current[id]
		switch {
		case existed && exists:
			for _, f := range op.Fields {
				if f.Volatile || !has(was, f.Name) || !has(is, f.Name) {
					continue
				}
				if x, y := was.Get(f.Name), is.Get(f.Name); !reflect.DeepEqual(x, y) {
					add("changed", id, f.Name, x, y)
				}
			}
		case truncated: // the other list stopped early, absence proves nothing
		case exists:
			add("added", id, nil, nil, nil)
		default:
			add("removed", id, nil, nil, nil)
		}
	}
	return out, complete
}

func has(r report.Record, name string) bool {
	return slices.ContainsFunc(r, func(c report.Cell) bool { return c.Name == name })
}

// Encode writes the snapshot as one compact JSON document.
func (s *Snapshot) Encode(out io.Writer) error {
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	return enc.Encode(s)
}
