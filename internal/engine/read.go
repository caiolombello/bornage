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

type condition struct {
	field *catalog.Field
	value any
	text  string
}

type read struct {
	op     *catalog.Op
	fields []*catalog.Field // projected, including filter-only fields
	show   []*catalog.Field // returned
	count  *catalog.Field   // groups instead of rows, when set
	where  []condition
	sql    bool
}

func decode(data []byte, v any) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	return d.Decode(v) == nil && d.Decode(new(any)) == io.EOF
}

func (e *Engine) aws(ctx context.Context, t config.Target, args ...string) ([]byte, string) {
	return e.run(ctx, "aws", append([]string{"--profile", t.Profile, "--region", t.Region,
		"--output", "json", "--no-cli-pager", "--no-cli-auto-prompt"}, args...)...)
}

// attest confirms that the profile resolves to the configured account and
// role before anything else is read with it.
func (e *Engine) attest(ctx context.Context, t config.Target) string {
	data, code := e.aws(ctx, t, "sts", "get-caller-identity", "--query", "{Account:Account,Arn:Arn}")
	if code != "" {
		return code
	}
	var caller struct{ Account, Arn string }
	if !decode(data, &caller) {
		return "invalid_response"
	}
	arn := strings.Split(caller.Arn, ":")
	if caller.Account != t.Account || len(arn) != 6 || arn[0] != "arn" || arn[2] != "sts" || arn[3] != "" || arn[4] != t.Account {
		return "identity_mismatch"
	}
	principal := strings.Split(arn[5], "/")
	if len(principal) != 3 || principal[0] != "assumed-role" || principal[1] != t.Role || principal[2] == "" {
		return "identity_mismatch"
	}
	return ""
}

// Projection returns the fixed JMESPath for an operation. The AWS CLI applies
// it before writing, so dropped fields never reach bornage.
func Projection(op *catalog.Op, fields []*catalog.Field) string {
	var parts []string
	if op.Owner != "" && op.Group == "" {
		parts = append(parts, "_owner:"+op.Owner)
	}
	for _, f := range fields {
		parts = append(parts, f.Name+":"+f.Path)
	}
	items := op.Items + "[].{" + strings.Join(parts, ",") + "}"
	if op.Group != "" {
		items = op.Group + "[].{_owner:" + op.Owner + ",_items:" + items + "}"
	}
	return "{rows:" + items + ",more:NextToken!=`null`}"
}

func (e *Engine) readAWS(ctx context.Context, t config.Target, r read) ([]report.Record, bool, string) {
	args := append([]string{r.op.Service, r.op.Command}, r.op.Extra...)
	if !r.op.Unpaged {
		args = append(args, "--max-items", strconv.Itoa(sourceLimit))
	}
	if !r.op.Unpaged && !r.op.NativePageSize {
		args = append(args, "--page-size", strconv.Itoa(cmp.Or(r.op.PageSize, 100)))
	}
	args = append(args, "--query", Projection(r.op, r.fields))
	data, code := e.aws(ctx, t, args...)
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
	out, ok := validate(rows, r)
	if !ok {
		return nil, false, "invalid_response"
	}
	// The service does not promise an order. Sort so budgets keep the same prefix.
	key := r.op.Key().Name
	slices.SortStableFunc(out, func(a, b report.Record) int {
		return strings.Compare(a.Get(key).(string), b.Get(key).(string))
	})
	if len(out) > sourceLimit { // only an unpaged operation can get here
		return out[:sourceLimit], true, ""
	}
	return out, *reply.More, ""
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

func (r read) match(rec report.Record) bool {
	for _, c := range r.where {
		switch v := rec.Get(c.field.Name).(type) {
		case []string:
			if s, ok := c.value.(string); !ok || !slices.Contains(v, s) {
				return false
			}
		default:
			if v != c.value {
				return false
			}
		}
	}
	return true
}
