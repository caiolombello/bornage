package engine

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/report"
)

// sourceLimit caps items per read. One more would signal truncation.
const sourceLimit = 10000

type read struct {
	op     *catalog.Op
	fields []*catalog.Field // projected, including filter-only fields
	show   []*catalog.Field // returned
	count  *catalog.Field   // groups instead of rows, when set
	where  []condition
	sql    bool
	lists  *lists            // shared between reads of one run, may be nil
	only   func(string) bool // skips values of the last step, may be nil
	given  []string          // the arguments that catalog.Op.Given names
	parent string            // the only value of the first step to go on with, when set
	public bool              // limits the list to what everyone may use, see catalog.Op.Public
	// partial keeps what was read when AWS denies some of the calls, together
	// with the error. For readers that treat the rest as unknown.
	partial bool
}

func decode(data []byte, v any) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF
}

func (e *Engine) aws(ctx context.Context, t config.Target, args ...string) ([]byte, string) {
	return e.start(ctx, "aws", append([]string{"--profile", t.Profile, "--region", t.Region,
		"--output", "json", "--no-cli-pager", "--no-cli-auto-prompt"}, args...)...)
}

// start runs an adapter. Reads fan out into calls, so the limit on processes
// applies here.
func (e *Engine) start(ctx context.Context, tool string, args ...string) ([]byte, string) {
	if e.slots != nil {
		select {
		case e.slots <- struct{}{}:
			defer func() { <-e.slots }()
		case <-ctx.Done():
			return nil, "deadline_or_cancelled"
		}
	}
	return e.run(ctx, tool, args...)
}

// attest confirms that the profile resolves to the configured account and
// role before anything else is read with it.
func (e *Engine) attest(ctx context.Context, t config.Target) string {
	account, role, code := e.identity(ctx, t)
	if code == "" && (role == "" || account != t.Account || role != t.Role) {
		return "identity_mismatch"
	}
	return code
}

// identity asks AWS who the profile is. The role is empty for anything but an
// assumed role, such as an IAM user or root.
func (e *Engine) identity(ctx context.Context, t config.Target) (account, role, code string) {
	data, code := e.aws(ctx, t, "sts", "get-caller-identity", "--query", "{Account:Account,Arn:Arn}")
	if code != "" {
		return "", "", code
	}
	var caller struct{ Account, Arn string }
	if !decode(data, &caller) {
		return "", "", "invalid_response"
	}
	arn := strings.Split(caller.Arn, ":")
	if len(arn) != 6 || arn[0] != "arn" || arn[2] != "sts" || arn[3] != "" || arn[4] != caller.Account {
		return caller.Account, "", ""
	}
	principal := strings.Split(arn[5], "/")
	if len(principal) != 3 || principal[0] != "assumed-role" || principal[2] == "" {
		return caller.Account, "", ""
	}
	return caller.Account, principal[1], ""
}

// items is the part of a projection that lists rows.
func items(op *catalog.Op, fields []*catalog.Field) string {
	var parts []string
	if op.Owner != "" && op.Group == "" {
		parts = append(parts, "_owner:"+op.Owner)
	}
	for _, f := range fields {
		if f.Arg == "" {
			parts = append(parts, f.Name+":"+f.Path)
		}
	}
	list := op.Items + "[].{" + strings.Join(parts, ",") + "}"
	if op.Group != "" {
		list = op.Group + "[].{_owner:" + op.Owner + ",_items:" + list + "}"
	}
	return list
}

// Projection returns the fixed JMESPath for an operation. The AWS CLI applies
// it before writing, so dropped fields never reach bornage.
func Projection(op *catalog.Op, fields []*catalog.Field) string {
	among := ""
	for _, f := range fields {
		if f.Among != "" {
			among += ",among_" + f.Name + ":" + f.Among
		}
	}
	return "{rows:" + items(op, fields) + ",more:" + cmp.Or(op.More, "NextToken!=`null`") + among + "}"
}

// readAWS runs one operation, once or once per set of arguments its steps
// produced, and returns the rows sorted by key.
func (e *Engine) readAWS(ctx context.Context, t config.Target, r read) ([]report.Record, bool, string) {
	calls, more, code := e.arguments(ctx, t, r)
	if code != "" {
		return nil, false, code
	}
	parts, cut, codes := make([][]report.Record, len(calls)), make([]bool, len(calls)), make([]string, len(calls))
	each(len(calls), e.Workers, func(i int) {
		parts[i], cut[i], codes[i] = e.call(ctx, t, r, calls[i])
	})
	var out []report.Record
	for i := range calls {
		// Something listed a moment ago can be gone by now. That is not a failure.
		if codes[i] == "access_denied" && r.partial {
			code = codes[i]
		} else if codes[i] != "" && (codes[i] != "gone" || len(r.op.Steps) == 0) {
			return nil, false, codes[i]
		}
		out, more = append(out, parts[i]...), more || cut[i]
	}
	out, cutOff := sorted(out, r.op)
	return out, more || cutOff, code
}

// sorted orders rows by key, because the source does not promise an order and
// budgets should keep the same prefix. It also applies the limit.
func sorted(rows []report.Record, op *catalog.Op) ([]report.Record, bool) {
	key := op.Key().Name
	slices.SortStableFunc(rows, func(a, b report.Record) int {
		return strings.Compare(a.Get(key).(string), b.Get(key).(string))
	})
	if len(rows) > sourceLimit {
		return rows[:sourceLimit], true
	}
	return rows, false
}

// fixed fills the target into the arguments that the catalog declares.
func fixed(t config.Target, args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = strings.NewReplacer("{region}", t.Region, "{account}", t.Account).Replace(a)
	}
	return out
}

func (e *Engine) call(ctx context.Context, t config.Target, r read, extra []string) ([]report.Record, bool, string) {
	args := append([]string{r.op.Service, r.op.Command}, fixed(t, r.op.Extra)...)
	if r.public {
		args = append(args, r.op.Public...)
	}
	args = append(append(args, extra...), paging(r.op.Unpaged, r.op.NativePageSize, r.op.PageSize)...)
	data, code := e.aws(ctx, t, append(args, "--query", Projection(r.op, r.fields))...)
	if code == "unset" && r.op.Unset {
		empty := map[string]any{}
		for _, f := range r.fields {
			empty[f.Name] = nil
		}
		return accept([]map[string]any{empty}, false, r, args)
	}
	if code != "" {
		return nil, false, code
	}
	var reply struct {
		Rows []map[string]any `json:"rows"`
		More *bool            `json:"more"`
	}
	if !decode(data, &reply) || reply.Rows == nil || reply.More == nil {
		return nil, false, "invalid_response"
	}
	rows := reply.Rows
	if !narrow(data, rows, r.fields) {
		return nil, false, "invalid_response"
	}
	if r.op.Owner != "" {
		for _, row := range rows {
			if owner(row["_owner"]) != t.Account {
				return nil, false, "scope_mismatch"
			}
		}
	}
	if r.op.Group != "" {
		rows = nil
		for _, group := range reply.Rows {
			items, ok := group["_items"].([]any)
			if !ok {
				return nil, false, "invalid_response"
			}
			for _, item := range items {
				row, ok := item.(map[string]any)
				if !ok {
					return nil, false, "invalid_response"
				}
				rows = append(rows, row)
			}
		}
	}
	return accept(rows, *reply.More, r, args)
}

// narrow keeps the values of a field that the answer also lists elsewhere, see
// catalog.Field.Among.
func narrow(data []byte, rows []map[string]any, fields []*catalog.Field) bool {
	for _, f := range fields {
		if f.Among == "" {
			continue
		}
		var reply map[string]any
		if !decode(data, &reply) {
			return false
		}
		list, ok := reply["among_"+f.Name].([]any)
		if !ok {
			return false
		}
		among := map[string]bool{}
		for _, v := range list {
			if s, ok := v.(string); ok {
				among[s] = true
			}
		}
		for _, row := range rows {
			if values, ok := row[f.Name].([]any); ok {
				row[f.Name] = slices.DeleteFunc(values, func(v any) bool {
					s, ok := v.(string)
					return ok && !among[s] // anything else is for the validation to refuse
				})
			}
		}
	}
	return true
}

// accept validates the rows of one call, after adding what the answer leaves
// out because it was in the question.
func accept(rows []map[string]any, more bool, r read, args []string) ([]report.Record, bool, string) {
	for _, f := range r.fields {
		if at := slices.Index(args, f.Arg); f.Arg != "" && at >= 0 && at+1 < len(args) {
			for _, row := range rows {
				row[f.Name] = args[at+1]
			}
		}
	}
	out, ok := validate(rows, r)
	if !ok {
		return nil, false, "invalid_response"
	}
	return out, more, ""
}

func paging(unpaged, native bool, size int) []string {
	if unpaged {
		return nil
	}
	args := []string{"--max-items", strconv.Itoa(sourceLimit)}
	if !native {
		args = append(args, "--page-size", strconv.Itoa(cmp.Or(size, 100)))
	}
	return args
}

func owner(v any) string {
	s, _ := v.(string)
	if parts := strings.SplitN(s, ":", 6); len(parts) == 6 && parts[0] == "arn" {
		return parts[4]
	}
	return s
}

// validate rebuilds every row from its declared fields. Each field must be
// present, and the key must have a value.
func validate(rows []map[string]any, r read) ([]report.Record, bool) {
	out := make([]report.Record, 0, len(rows))
	for _, row := range rows {
		rec := make(report.Record, 0, len(r.fields))
		for _, f := range r.fields {
			raw, present := row[f.Name]
			v, ok := f.Check(raw)
			if !present || !ok || (v == nil && f == r.op.Key()) {
				return nil, false
			}
			rec = append(rec, report.Cell{Name: f.Name, Value: v})
		}
		out = append(out, rec)
	}
	return out, true
}

func (e *Engine) readSQL(ctx context.Context, t config.Target, r read) ([]report.Record, bool, string) {
	data, code := e.run(ctx, "steampipe", "query", scopedSQL(t, r), "--output", "json", "--progress=false")
	if code != "" {
		return nil, false, code
	}
	rows, ok := steampipeRows(data)
	if !ok || len(rows) > sourceLimit+1 {
		return nil, false, "invalid_response"
	}
	for _, row := range rows {
		if row["account_id"] != t.Account || row["region"] != t.Region {
			return nil, false, "scope_mismatch"
		}
	}
	more := len(rows) > sourceLimit
	out, ok := validate(rows[:min(len(rows), sourceLimit)], r)
	if !ok {
		return nil, false, "invalid_response"
	}
	return out, more, ""
}

// steampipeRows accepts the bare array of older releases and the
// {"rows":[...]} object that newer releases emit.
func steampipeRows(data []byte) ([]map[string]any, bool) {
	var rows []map[string]any
	if decode(data, &rows) && rows != nil {
		return rows, true
	}
	var wrapped struct {
		Rows []map[string]any `json:"rows"`
	}
	if decode(data, &wrapped) && wrapped.Rows != nil {
		return wrapped.Rows, true
	}
	return nil, false
}
