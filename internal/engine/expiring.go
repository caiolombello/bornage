package engine

import (
	"cmp"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/report"
)

// AWS has no API for these dates. scripts/runtimes.py reads its documentation.
//
//go:embed runtimes.json
var runtimesJSON []byte

type runtimeDates struct {
	Deprecated     string `json:"deprecated"`
	UpdatesBlocked string `json:"updates_blocked"`
}

var runtimes = func() (table struct {
	AsOf     string                  `json:"as_of"`
	Runtimes map[string]runtimeDates `json:"runtimes"`
}) {
	if err := json.Unmarshal(runtimesJSON, &table); err != nil {
		panic(err) // the file is part of the build
	}
	return table
}()

// expiringRule says which reads give the dates of one type. A type is only
// judged when all of them returned something usable.
type expiringRule struct {
	node  string
	needs []string
	find  func(*expiry)
}

const (
	eksVersions = "eks describe-cluster-versions"
	dbVersions  = "rds describe-db-major-engine-versions"
)

var expiringRules = []expiringRule{
	{node: "certificate", needs: []string{"acm list-certificates"}, find: (*expiry).certificates},
	{node: "eks_cluster", needs: []string{"eks describe-cluster", eksVersions}, find: func(x *expiry) { x.kubernetes("eks_cluster") }},
	{node: "eks_nodegroup", needs: []string{"eks describe-nodegroup", eksVersions}, find: func(x *expiry) { x.kubernetes("eks_nodegroup") }},
	{node: "db_cluster", needs: []string{"rds describe-db-clusters", dbVersions}, find: func(x *expiry) { x.databases("db_cluster") }},
	{node: "db_instance", needs: []string{"rds describe-db-instances", dbVersions}, find: func(x *expiry) { x.databases("db_instance") }},
	{node: "function", needs: []string{"lambda list-functions"}, find: (*expiry).functions},
}

// ExpiringTypes returns the resource types expiring can judge.
func ExpiringTypes() []string {
	var kinds []string
	for _, r := range expiringRules {
		kinds = append(kinds, r.node)
	}
	return kinds
}

// ExpiringOperations returns what expiring reads, for policy generation.
func ExpiringOperations() []*catalog.Op {
	return named(expiringRules, func(r expiringRule) []string { return r.needs })
}

// renewal is how close to its end a certificate that ACM renews by itself has
// to be before it is listed. ACM starts well before that, so by then
// something keeps it from renewing.
const renewal = 30

// Expiring lists what ends within a number of days, and what already ended.
func (e *Engine) Expiring(ctx context.Context, targets []config.Target, types []string, within int) (report.Report, error) {
	if within < 0 || within > 3650 {
		return report.Report{}, ErrWithin
	}
	var rules []expiringRule
	for _, r := range expiringRules {
		if len(types) == 0 || slices.Contains(types, r.node) {
			rules = append(rules, r)
		}
	}
	ops := named(rules, func(r expiringRule) []string { return r.needs })
	return e.survey(ctx, "expiring", targets, types, ExpiringTypes(), func(ctx context.Context, t config.Target) report.Result {
		res := report.Result{Scope: scope(t)}
		if code := e.attest(ctx, t); code != "" {
			res.Error = problem(code)
			return res
		}
		x := &expiry{now: e.now().UTC(), within: within, rows: map[string][]report.Record{}}
		rows, sources := e.readAll(ctx, t, ops, allFields)
		reads := map[string]report.Source{}
		for i, op := range ops {
			x.rows[op.Node], reads[op.Name()] = rows[i], sources[i]
		}
		for _, r := range rules {
			usable, complete := true, true
			for _, name := range r.needs {
				usable = usable && reads[name].Error == nil
				complete = complete && !reads[name].Truncated
			}
			if usable {
				r.find(x)
			}
			if !usable || !complete {
				res.NotChecked = append(res.NotChecked, r.node)
			}
		}
		(&graph{reads: sources}).account(&res)
		res.Note = x.note()
		slices.SortStableFunc(x.found, func(a, b report.Record) int {
			return strings.Compare(a.Get("date").(string), b.Get("date").(string))
		})
		digest(&res, x.found, types, "type")
		return res
	})
}

// expiry collects the findings of one target.
type expiry struct {
	now      time.Time
	within   int
	rows     map[string][]report.Record
	found    []report.Record
	undated  []string // versions AWS publishes no date for
	images   int      // functions whose runtime sits in a container image
	runtimes bool     // whether the shipped table was used
}

func (x *expiry) days(date time.Time) int {
	day := func(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }
	return int(day(date).Sub(day(x.now)).Hours() / 24)
}

func (x *expiry) add(kind string, row report.Record, name, version any, date time.Time, why string) {
	x.found = append(x.found, report.Record{{Name: "type", Value: kind}, {Name: "id", Value: row[0].Value}, {Name: "name", Value: name}, {Name: "version", Value: version},
		{Name: "date", Value: date.UTC().Format(time.DateOnly)}, {Name: "days_left", Value: x.days(date)}, {Name: "why", Value: why}})
}

func moment(v any) (time.Time, bool) {
	s, _ := v.(string)
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil
}

// certificates leaves out what nothing uses, which unused lists.
func (x *expiry) certificates() {
	for _, row := range x.rows["certificate"] {
		date, ok := moment(row.Get("not_after"))
		if !ok || row.Get("in_use") != true {
			continue
		}
		left, why := x.days(date), "expires and ACM does not renew it"
		if row.Get("renewal_eligibility") == "ELIGIBLE" {
			if left > min(renewal, x.within) {
				continue
			}
			why = "expires and ACM has not renewed it yet"
		}
		if date.Before(x.now) {
			why = "expired"
		}
		if left <= x.within {
			x.add("certificate", row, row.Get("domain_name"), nil, date, why)
		}
	}
}

// supported lists a resource by the support dates of its version. Extended
// support is listed for as long as it lasts, because AWS charges for it.
func (x *expiry) supported(kind string, row report.Record, version any, dates report.Record, charged string) {
	standard, ok := moment(dates.Get("standard_support_ends"))
	if !ok {
		return
	}
	extended, more := moment(dates.Get("extended_support_ends"))
	switch {
	case x.now.Before(standard):
		why := "standard support ends"
		if more {
			why += charged
		}
		if x.days(standard) <= x.within {
			x.add(kind, row, nil, version, standard, why)
		}
	case !more:
		x.add(kind, row, nil, version, standard, "support ended")
	case !x.now.Before(extended):
		x.add(kind, row, nil, version, extended, "extended support ended")
	case x.days(extended) <= x.within:
		x.add(kind, row, nil, version, extended, "extended support ends")
	default:
		if charged == "" {
			charged = ", extended support"
		}
		x.add(kind, row, nil, version, standard, "standard support ended"+charged+" until "+extended.UTC().Format(time.DateOnly))
	}
}

func (x *expiry) kubernetes(kind string) {
	dates := map[any]report.Record{}
	for _, row := range x.rows["eks_version"] {
		dates[row.Get("version")] = row
	}
	charged := ", extended support costs more"
	if kind == "eks_nodegroup" { // AWS charges for the cluster
		charged = ""
	}
	for _, row := range x.rows[kind] {
		version, _ := row.Get("version").(string)
		if dates[version].Get("standard_support_ends") == nil {
			x.unknown("kubernetes " + version)
			continue
		}
		x.supported(kind, row, version, dates[version], charged)
	}
}

func (x *expiry) databases(kind string) {
	dates := map[string]report.Record{}
	for _, row := range x.rows["db_engine_version"] {
		dates[row[0].Value.(string)] = row
	}
	for _, row := range x.rows[kind] {
		engine, _ := row.Get("engine").(string)
		version, _ := row.Get("engine_version").(string)
		if kind == "db_instance" && slices.ContainsFunc([]string{"aurora", "docdb", "neptune"}, func(p string) bool { return strings.HasPrefix(engine, p) }) {
			continue // its cluster decides the version
		}
		// The major version is one part for PostgreSQL and two for MySQL, and
		// Aurora adds its own after it. The longest one AWS lists is right.
		major := version
		for major != "" && dates[engine+"/"+major] == nil {
			major = major[:max(strings.LastIndexByte(major, '.'), 0)]
		}
		if found := dates[engine+"/"+major]; found.Get("standard_support_ends") != nil {
			x.supported(kind, row, engine+" "+version, found, ", extended support costs more")
		} else {
			x.unknown(engine + " " + cmp.Or(major, version))
		}
	}
}

func (x *expiry) functions() {
	for _, row := range x.rows["function"] {
		name, _ := row.Get("runtime").(string)
		if name == "" {
			x.images++
			continue
		}
		x.runtimes = true
		dates, known := runtimes.Runtimes[name]
		date, err := time.Parse(time.DateOnly, dates.Deprecated)
		if !known || err != nil {
			x.unknown("lambda " + name)
			continue
		}
		why := "AWS stops patching the runtime"
		if date.Before(x.now) {
			why = "AWS no longer patches the runtime"
		}
		if dates.UpdatesBlocked != "" {
			why += ", updates to the function are blocked from " + dates.UpdatesBlocked
		}
		if x.days(date) <= x.within {
			x.add("function", row, nil, name, date, why)
		}
	}
}

func (x *expiry) unknown(version string) {
	if !slices.Contains(x.undated, version) {
		x.undated = append(x.undated, version)
	}
}

// note names what has no date, because silence would read as supported.
func (x *expiry) note() string {
	var notes []string
	if x.runtimes {
		notes = append(notes, "Lambda dates come from the AWS documentation of "+runtimes.AsOf+".")
	}
	if n := len(x.undated); n > 0 {
		slices.Sort(x.undated)
		list := strings.Join(x.undated[:min(n, 10)], ", ")
		if n > 10 {
			list += fmt.Sprintf(" and %d more", n-10)
		}
		notes = append(notes, "No support date known for: "+list+".")
	}
	if x.images > 0 {
		notes = append(notes, fmt.Sprintf("Functions from a container image, whose runtime bornage does not see: %d.", x.images))
	}
	return strings.Join(notes, " ")
}
