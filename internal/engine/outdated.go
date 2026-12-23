package engine

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/report"
)

const (
	eksClusters = "eks describe-cluster"
	eksAddons   = "eks describe-addon"
	eksInsights = "eks list-insights"
	eksDetails  = "eks describe-insight"
	addonOffers = "eks describe-addon-versions"
)

type outdatedRule struct {
	node  string
	needs []string
	helps []string
	find  func(*outdated)
}

var outdatedRules = []outdatedRule{
	{node: "eks_insight", needs: []string{eksClusters, eksInsights}, helps: []string{eksDetails}, find: (*outdated).insights},
	{node: "eks_addon", needs: []string{eksClusters, eksAddons}, find: (*outdated).addons},
}

func (r outdatedRule) reads() []string { return slices.Concat(r.needs, r.helps) }

// OutdatedTypes returns the types outdated can judge.
func OutdatedTypes() []string {
	var kinds []string
	for _, r := range outdatedRules {
		kinds = append(kinds, r.node)
	}
	return kinds
}

// OutdatedOperations returns what outdated reads, for policy generation.
func OutdatedOperations() []*catalog.Op {
	return append(named(outdatedRules, outdatedRule.reads), catalog.Lookup("eks_addon_version"))
}

// Outdated lists what EKS warns about before an upgrade, and add-ons behind
// the version that EKS installs by default.
func (e *Engine) Outdated(ctx context.Context, targets []config.Target, types []string) (report.Report, error) {
	var rules []outdatedRule
	for _, r := range outdatedRules {
		if len(types) == 0 || slices.Contains(types, r.node) {
			rules = append(rules, r)
		}
	}
	ops := named(rules, outdatedRule.reads)
	return e.survey(ctx, "outdated", targets, types, OutdatedTypes(), func(ctx context.Context, t config.Target) report.Result {
		res := report.Result{Scope: scope(t)}
		if code := e.attest(ctx, t); code != "" {
			res.Error = problem(code)
			return res
		}
		x := &outdated{rows: map[string][]report.Record{}, version: map[string]string{}, offers: map[[2]string]offer{}, unsure: map[string]bool{}}
		rows, sources := e.readAll(ctx, t, ops, allFields)
		reads := map[string]report.Source{}
		for i, op := range ops {
			x.rows[op.Node], reads[op.Name()] = rows[i], sources[i]
		}
		for _, row := range x.rows["eks_cluster"] {
			x.version[row[0].Value.(string)], _ = row.Get("version").(string)
		}
		usable := func(r outdatedRule) bool {
			return !slices.ContainsFunc(r.needs, func(name string) bool { return reads[name].Error != nil })
		}
		if slices.ContainsFunc(rules, func(r outdatedRule) bool { return r.node == "eks_addon" && usable(r) }) {
			if source, asked := e.addonOffers(ctx, t, x); asked {
				sources = append(sources, source)
			}
		}
		for _, r := range rules {
			if usable(r) {
				r.find(x)
			}
			if !usable(r) || x.unsure[r.node] || slices.ContainsFunc(r.needs, func(name string) bool { return reads[name].Truncated }) {
				res.NotChecked = append(res.NotChecked, r.node)
			}
		}
		(&graph{reads: sources}).account(&res)
		res.Note = strings.TrimSpace(strings.Join(x.notes, " ") + " " + res.Note)
		slices.SortStableFunc(x.found, func(a, b finding) int {
			return cmp.Or(cmp.Compare(a.rank, b.rank), strings.Compare(a.row.Get("cluster").(string), b.row.Get("cluster").(string)))
		})
		var records []report.Record
		for _, f := range x.found {
			records = append(records, f.row)
		}
		digest(&res, records, types, "type")
		return res
	})
}

type finding struct {
	rank int
	row  report.Record
}

// offer is what EKS has of one add-on for one version of Kubernetes.
type offer struct {
	versions        []string
	standard, newer string // the default version, and the highest one
	known           bool
}

type outdated struct {
	rows    map[string][]report.Record
	version map[string]string // of Kubernetes, by cluster
	offers  map[[2]string]offer
	found   []finding
	unsure  map[string]bool // types with something left to judge
	notes   []string
}

func (x *outdated) add(rank int, kind, id, cluster string, name, version, wanted any, why string, details []string) {
	if details == nil {
		details = []string{}
	}
	x.found = append(x.found, finding{rank, report.Record{{Name: "type", Value: kind}, {Name: "id", Value: id}, {Name: "cluster", Value: cluster}, {Name: "name", Value: name},
		{Name: "version", Value: version}, {Name: "default_version", Value: wanted}, {Name: "why", Value: why}, {Name: "details", Value: details}}})
}

// shownDetails limits the objects named next to one insight.
const shownDetails = 10

// insights passes on what EKS itself found. Whether a cluster can go back to
// the version before is a question of the week after an upgrade, not this one.
func (x *outdated) insights() {
	details := map[string]report.Record{}
	for _, row := range x.rows["eks_insight_detail"] {
		details[row[0].Value.(string)] = row
	}
	judged := map[any]bool{}
	for _, row := range x.rows["eks_insight"] {
		cluster, _ := row.Get("cluster_name").(string)
		judged[cluster] = true
		if row.Get("status") == "PASSING" || row.Get("category") == "ROLLBACK_READINESS" {
			continue
		}
		rank, why := 1, "EKS warns, it may cause trouble"
		switch row.Get("status") {
		case "ERROR":
			rank, why = 0, "EKS reports an error, solve it before the upgrade"
			if row.Get("category") != "UPGRADE_READINESS" {
				why = "EKS reports an error"
			}
		case "WARNING":
		default:
			rank, why = 2, "EKS could not tell"
		}
		id := row[0].Value.(string)
		var list []string
		for _, api := range texts(details[id].Get("apis")) {
			list = append(list, "in use: "+api)
		}
		for _, field := range []string{"replaced_with", "removed_in", "objects", "addons"} {
			for _, v := range texts(details[id].Get(field)) {
				list = append(list, strings.ReplaceAll(field, "_", " ")+": "+v)
			}
		}
		if len(list) > shownDetails {
			list = append(list[:shownDetails], fmt.Sprintf("and %d more", len(list)-shownDetails))
		}
		x.add(rank, "eks_insight", id, cluster, row.Get("name"), row.Get("kubernetes_version"), nil, why, list)
	}
	var none []string
	for cluster := range x.version {
		if !judged[cluster] {
			none = append(none, cluster)
		}
	}
	if len(none) > 0 {
		slices.Sort(none)
		x.unsure["eks_insight"] = true
		x.notes = append(x.notes, "EKS has no insights for: "+some(none)+".")
	}
}

// addonOffers asks once for each add-on and version of Kubernetes in use.
func (e *Engine) addonOffers(ctx context.Context, t config.Target, x *outdated) (report.Source, bool) {
	var ask [][2]string
	for _, row := range x.rows["eks_addon"] {
		name, _ := row.Get("addon_name").(string)
		cluster, _ := row.Get("cluster_name").(string)
		if key := [2]string{name, x.version[cluster]}; name != "" && key[1] != "" && !slices.Contains(ask, key) {
			ask = append(ask, key)
		}
	}
	source := report.Source{Operation: addonOffers}
	if len(ask) > callLimit {
		ask, source.Truncated = ask[:callLimit], true
	}
	op := catalog.Lookup("eks_addon_version")
	offers, codes := make([]offer, len(ask)), make([]string, len(ask))
	each(len(ask), e.Workers, func(i int) {
		var rows []report.Record
		var cut bool
		rows, cut, codes[i] = e.call(ctx, t, read{op: op, fields: allFields(op)}, []string{op.Given[0], ask[i][0], op.Given[1], ask[i][1]})
		offers[i] = readOffer(rows, codes[i] == "" && !cut)
	})
	for i, key := range ask {
		x.offers[key] = offers[i]
		source.Observed += len(offers[i].versions)
		if codes[i] != "" {
			source.Error = problem(codes[i])
		}
	}
	return source, len(ask) > 0
}

func readOffer(rows []report.Record, known bool) offer {
	o := offer{known: known}
	for _, row := range rows {
		version := row[0].Value.(string)
		o.versions = append(o.versions, version)
		if row.Get("default") == true {
			o.standard = version
		}
		if older, ok := olderAddon(o.newer, version); o.newer == "" || (ok && older) {
			o.newer = version
		}
	}
	return o
}

func (x *outdated) addons() {
	var unknown []string
	for _, row := range x.rows["eks_addon"] {
		id := row[0].Value.(string)
		name, _ := row.Get("addon_name").(string)
		cluster, _ := row.Get("cluster_name").(string)
		version, _ := row.Get("version").(string)
		kubernetes := x.version[cluster]
		add := func(rank int, wanted, why string, details []string) {
			x.add(rank, "eks_addon", id, cluster, name, version, maybe(wanted), why, details)
		}
		if issues := texts(row.Get("health_issues")); len(issues) > 0 {
			add(0, "", "EKS reports a problem with it", issues)
		}
		o := x.offers[[2]string{name, kubernetes}]
		if !o.known || len(o.versions) == 0 {
			unknown = append(unknown, id)
			continue
		}
		var details []string
		if o.newer != o.standard && o.newer != "" {
			details = []string{"newest: " + o.newer}
		}
		if !slices.Contains(o.versions, version) {
			add(0, o.standard, "EKS does not offer this version for Kubernetes "+kubernetes, details)
			continue
		}
		older, comparable := olderAddon(version, o.standard)
		switch {
		case !comparable: // also when no version is the default
			unknown = append(unknown, id)
		case older:
			add(1, o.standard, "older than the default for Kubernetes "+kubernetes, details)
		}
	}
	if len(unknown) > 0 {
		slices.Sort(unknown)
		x.unsure["eks_addon"] = true
		x.notes = append(x.notes, "No version to compare with is known for: "+some(unknown)+".")
	}
	if len(x.rows["eks_addon"]) > 0 || len(x.version) > 0 {
		x.notes = append(x.notes, "Only add-ons that EKS manages are compared, not what was installed by hand or with Helm.")
	}
}

var addonVersion = regexp.MustCompile(`^v?([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})(?:-eksbuild\.([0-9]{1,6}))?$`)

// olderAddon compares versions such as v1.23.4-eksbuild.3. The second result
// is false when one of them is written in another way.
func olderAddon(a, b string) (older, ok bool) {
	parse := func(s string) (parts []int) {
		for _, m := range addonVersion.FindStringSubmatch(s) {
			n, _ := strconv.Atoi(m)
			parts = append(parts, n)
		}
		return parts
	}
	x, y := parse(a), parse(b)
	if x == nil || y == nil {
		return false, false
	}
	return slices.Compare(x[1:], y[1:]) < 0, true
}
