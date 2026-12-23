package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"reflect"
	"regexp"
	"slices"
	"time"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/report"
)

const (
	findingsSchema = "bornage-exposed/v1"
	findingsSize   = 32 << 20
)

// Findings is what exposed saw in one target at one moment, before any limit.
type Findings struct {
	Schema string       `json:"schema"`
	Taken  string       `json:"taken_at"`
	Scope  report.Scope `json:"scope"`
	// Types holds the types that were asked for. None means all, so that a
	// later version also looks at the types it added.
	Types []string `json:"types"`
	// Checked holds the types that were judged completely. Only for those is
	// an absence worth anything.
	Checked []string        `json:"checked"`
	Records []report.Record `json:"records"`
}

var (
	findingID   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+=,-]{0,639}$`)
	findingName = catalog.Field{Kind: catalog.Text}
	findingPort = regexp.MustCompile(`^(all|[a-z0-9]{1,16}(/[0-9]{1,5}(-[0-9]{1,5})?)?)$`)
	findingWhy  = regexp.MustCompile(`^[A-Za-z0-9 ,.-]+$`)
)

// ReadFindings validates a saved file as strictly as an adapter reply. A file
// can be edited, and its values end up in a terminal or a model. The reason
// is free text, so it is only ever compared, never printed.
func ReadFindings(in io.Reader) (*Findings, error) {
	data, err := io.ReadAll(io.LimitReader(in, findingsSize+1))
	if err != nil || len(data) > findingsSize {
		return nil, ErrFindings
	}
	var raw struct {
		Findings
		Records []struct {
			Type   string   `json:"type"`
			ID     string   `json:"id"`
			Name   *string  `json:"name"`
			Why    string   `json:"why"`
			Ports  []string `json:"ports"`
			IPs    []string `json:"public_ips"`
			Groups []string `json:"security_group_ids"`
			Role   string   `json:"role"` // since 0.7.0
			Access string   `json:"role_access"`
		} `json:"records"`
	}
	if !decode(data, &raw) || raw.Schema != findingsSchema || !validScope(raw.Scope) {
		return nil, ErrFindings
	}
	taken, err := time.Parse(time.RFC3339, raw.Taken)
	if err != nil {
		return nil, ErrFindings
	}
	valid := ExposedTypes()
	out := &Findings{Schema: raw.Schema, Taken: taken.UTC().Format(time.RFC3339), Scope: raw.Scope}
	for _, kind := range raw.Types {
		if !slices.Contains(valid, kind) || slices.Contains(out.Types, kind) {
			return nil, ErrFindings
		}
		out.Types = append(out.Types, kind)
	}
	for _, kind := range raw.Checked { // another version may know other types
		if slices.Contains(valid, kind) {
			out.Checked = append(out.Checked, kind)
		}
	}
	for _, r := range raw.Records {
		if !slices.Contains(valid, r.Type) {
			continue
		}
		bad := func(list []string, ok func(string) bool) bool {
			return slices.ContainsFunc(list, func(s string) bool { return !ok(s) })
		}
		if !findingID.MatchString(r.ID) || !findingWhy.MatchString(r.Why) || bad(r.Ports, findingPort.MatchString) || bad(r.Groups, findingID.MatchString) ||
			(r.Role != "" && !findingID.MatchString(r.Role)) || !slices.Contains([]string{"", fullAccess, fullBounded, notFull}, r.Access) ||
			bad(r.IPs, func(s string) bool { a, err := netip.ParseAddr(s); return err == nil && a.Zone() == "" }) {
			return nil, ErrFindings
		}
		var name any
		if r.Name != nil {
			name, _ = findingName.Check(*r.Name)
		}
		out.Records = append(out.Records, held(reachable(r.Type, r.ID, name, r.Why, reach{ports: r.Ports, addresses: r.IPs, groups: r.Groups}), r.Role, r.Access))
	}
	return out, nil
}

// Encode writes the findings as one compact JSON document.
func (f *Findings) Encode(out io.Writer) error {
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	return enc.Encode(f)
}

// ExposedSince lists what is open in one target and returns all of it for a
// later comparison. With earlier findings the report holds the differences
// only, for the types those findings covered.
func (e *Engine) ExposedSince(ctx context.Context, targets []config.Target, types []string, before *Findings) (*Findings, report.Report, error) {
	if len(targets) != 1 {
		return nil, report.Report{}, ErrFindingsTarget
	}
	if before != nil {
		if len(types) > 0 {
			return nil, report.Report{}, ErrFindingsTypes
		}
		if before.Scope.Account != targets[0].Account || before.Scope.Region != targets[0].Region {
			return nil, report.Report{}, ErrFindingsScope // before AWS is contacted
		}
		types = before.Types
	}
	var after *Findings
	rep, err := e.survey(ctx, "exposed", targets, types, ExposedTypes(), func(ctx context.Context, t config.Target) report.Result {
		taken := time.Now().UTC().Format(time.RFC3339)
		res, found := e.exposed(ctx, t, types)
		if res.Error != nil {
			return res
		}
		after = &Findings{Schema: findingsSchema, Taken: taken, Scope: *res.Scope, Types: append([]string{}, types...), Records: append([]report.Record{}, found...)}
		for _, kind := range ExposedTypes() {
			if (len(types) == 0 || slices.Contains(types, kind)) && !slices.Contains(res.NotChecked, kind) {
				after.Checked = append(after.Checked, kind)
			}
		}
		if before == nil {
			digest(&res, slices.Clone(found), types, "type")
		} else {
			digest(&res, since(before, after), types, "change", "type")
		}
		return res
	})
	if before != nil && after != nil {
		rep.Compared = &report.Compared{Before: before.Taken, After: after.Taken}
	}
	return after, rep, err
}

// since says what differs. A finding is only called new when the earlier run
// had judged its type, and only called gone when this one did.
func since(before, after *Findings) []report.Record {
	type key struct{ kind, id string }
	index := func(f *Findings) map[key]report.Record {
		out := map[key]report.Record{}
		for _, r := range f.Records {
			out[key{r.Get("type").(string), r.Get("id").(string)}] = r
		}
		return out
	}
	old, current := index(before), index(after)
	var out []report.Record
	add := func(change string, r report.Record, why, was any) {
		out = append(out, report.Record{{Name: "change", Value: change}, {Name: "type", Value: r.Get("type")}, {Name: "id", Value: r.Get("id")}, {Name: "name", Value: r.Get("name")},
			{Name: "why", Value: why}, {Name: "ports", Value: r.Get("ports")}, {Name: "ports_before", Value: was},
			{Name: "public_ips", Value: r.Get("public_ips")}, {Name: "security_group_ids", Value: r.Get("security_group_ids")},
			{Name: "role", Value: r.Get("role")}, {Name: "role_access", Value: r.Get("role_access")}})
	}
	for _, r := range after.Records {
		kind := r.Get("type").(string)
		was, known := old[key{kind, r.Get("id").(string)}]
		access := was.Get("role_access") // unknown on one side is not a change
		gained := access != nil && r.Get("role_access") != nil && access != r.Get("role_access")
		switch {
		case !known && slices.Contains(before.Checked, kind):
			add("new", r, r.Get("why"), nil)
		case !known:
			add("maybe_new", r, r.Get("why"), nil)
		case !reflect.DeepEqual(was.Get("ports"), r.Get("ports")) || was.Get("why") != r.Get("why") || gained:
			why := r.Get("why")
			if gained {
				why = fmt.Sprintf("%s, role_access was %s", why, access)
			}
			add("changed", r, why, was.Get("ports"))
		}
	}
	for _, r := range before.Records {
		kind := r.Get("type").(string)
		if _, still := current[key{kind, r.Get("id").(string)}]; !still && slices.Contains(after.Checked, kind) {
			was := r.Get("ports")
			r = reachable(kind, r.Get("id").(string), r.Get("name"), "", reach{})
			add("gone", r, "no longer listed", was)
		}
	}
	rank := []string{"new", "maybe_new", "changed", "gone"}
	slices.SortStableFunc(out, func(a, b report.Record) int {
		return cmp.Compare(slices.Index(rank, a.Get("change").(string)), slices.Index(rank, b.Get("change").(string)))
	})
	return out
}
