package engine

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/caiolombello/bornage/internal/fixture/fixturetest"
)

func at(day string) func() time.Time {
	t, err := time.Parse(time.RFC3339, day+"T12:00:00Z")
	if err != nil {
		panic(err)
	}
	return func() time.Time { return t }
}

func TestExpiring(t *testing.T) {
	const (
		certs    = "acm list-certificates"
		clusters = "eks describe-cluster"
		dbs      = "rds describe-db-instances"
		groups   = "rds describe-db-clusters"
		funcs    = "lambda list-functions"
		lists    = "eks list-clusters ids"
	)
	cert := func(end, renewal, used string) string {
		return `{"certificate_arn":"arn:aws:acm:us-east-1:111111111111:certificate/1","domain_name":"a.example.com","not_after":"` + end + `T00:00:00Z","in_use":` + used + `,"renewal_eligibility":"` + renewal + `"}`
	}
	db := func(engine, version string) string {
		return `{"db_instance_identifier":"db","engine":"` + engine + `","engine_version":"` + version + `"}`
	}
	dates := `{"engine_version":"mysql/8.0","standard_support_ends":"2026-07-31T23:59:59Z","extended_support_ends":"2029-07-31T23:59:59Z"},
		{"engine_version":"postgres/14","standard_support_ends":"2027-02-28T23:59:59Z","extended_support_ends":"2030-02-28T23:59:59Z"},
		{"engine_version":"postgres/11","standard_support_ends":"2024-02-29T23:59:59Z","extended_support_ends":"2027-03-01T23:59:59Z"},
		{"engine_version":"postgres/9","standard_support_ends":"2021-02-28T23:59:59Z","extended_support_ends":"2022-02-28T23:59:59Z"},
		{"engine_version":"mariadb/10.6","standard_support_ends":"2026-12-31T23:59:59Z"},{"engine_version":"mariadb/10.5","standard_support_ends":"2026-08-31T23:59:59Z"},
		{"engine_version":"aurora-mysql/8.0","standard_support_ends":"2027-01-01T00:00:00Z","extended_support_ends":"2029-07-31T23:59:59Z"},
		{"engine_version":"oracle-ee/19"}`
	versions := `{"version":"1.34","standard_support_ends":"2026-12-02T00:00:00Z","extended_support_ends":"2027-12-02T00:00:00Z"}`
	const charged = ", extended support costs more"
	for name, tc := range map[string]struct {
		kind       string
		s          estate
		want       string
		note       string
		notChecked bool
	}{
		"imported, soon":           {"certificate", estate{certs: cert("2027-01-10", "INELIGIBLE", "true")}, "2027-01-10 18 expires and ACM does not renew it", "", false},
		"imported, later":          {"certificate", estate{certs: cert("2027-06-10", "INELIGIBLE", "true")}, "", "", false},
		"imported, last day":       {"certificate", estate{certs: cert("2027-03-23", "INELIGIBLE", "true")}, "2027-03-23 90 expires and ACM does not renew it", "", false},
		"the day after that":       {"certificate", estate{certs: cert("2027-03-24", "INELIGIBLE", "true")}, "", "", false},
		"ACM still has time":       {"certificate", estate{certs: cert("2027-02-10", "ELIGIBLE", "true")}, "", "", false},
		"ACM is late":              {"certificate", estate{certs: cert("2027-01-10", "ELIGIBLE", "true")}, "2027-01-10 18 expires and ACM has not renewed it yet", "", false},
		"expired long ago":         {"certificate", estate{certs: cert("2024-01-10", "INELIGIBLE", "true")}, "2024-01-10 -1078 expired", "", false},
		"expired, unused":          {"certificate", estate{certs: cert("2024-01-10", "INELIGIBLE", "false")}, "", "", false},
		"certificates are denied":  {"certificate", estate{certs: "!access_denied"}, "", "", true},
		"certificates stop early":  {"certificate", estate{certs: "+" + cert("2027-01-10", "INELIGIBLE", "true")}, "2027-01-10 18 expires and ACM does not renew it", "", true},
		"cluster, extended":        {"eks_cluster", estate{lists: `"c"`, clusters: `{"name":"c","version":"1.34"}`, eksVersions: versions}, "2026-12-02 -21 standard support ended" + charged + " until 2027-12-02", "", false},
		"nodes are not charged":    {"eks_nodegroup", estate{lists: `"c"`, "eks list-nodegroups ids": `"n"`, "eks describe-nodegroup": `{"name":"c/n","version":"1.34"}`, eksVersions: versions}, "2026-12-02 -21 standard support ended, extended support until 2027-12-02", "", false},
		"cluster without a date":   {"eks_cluster", estate{lists: `"c"`, clusters: `{"name":"c","version":"1.99"}`, eksVersions: versions}, "", "No support date known for: kubernetes 1.99.", false},
		"versions are denied":      {"eks_cluster", estate{lists: `"c"`, clusters: `{"name":"c","version":"1.34"}`, eksVersions: "!access_denied"}, "", "", true},
		"two part version":         {"db_instance", estate{dbs: db("mysql", "8.0.42"), dbVersions: dates}, "2026-07-31 -145 standard support ended" + charged + " until 2029-07-31", "", false},
		"one part version, soon":   {"db_instance", estate{dbs: db("postgres", "14.9"), dbVersions: dates}, "2027-02-28 67 standard support ends" + charged, "", false},
		"extended support ends":    {"db_instance", estate{dbs: db("postgres", "11.22"), dbVersions: dates}, "2027-03-01 68 extended support ends", "", false},
		"both are over":            {"db_instance", estate{dbs: db("postgres", "9.6"), dbVersions: dates}, "2022-02-28 -1759 extended support ended", "", false},
		"no extended, soon":        {"db_instance", estate{dbs: db("mariadb", "10.6.20"), dbVersions: dates}, "2026-12-31 8 standard support ends", "", false},
		"no extended, over":        {"db_instance", estate{dbs: db("mariadb", "10.5.29"), dbVersions: dates}, "2026-08-31 -114 support ended", "", false},
		"engine without dates":     {"db_instance", estate{dbs: db("oracle-ee", "19.0.0.0.ru-2026-01.rur-2026-01.r1"), dbVersions: dates}, "", "No support date known for: oracle-ee 19.", false},
		"engine AWS does not list": {"db_instance", estate{dbs: db("mysql", "5.6.51"), dbVersions: dates}, "", "No support date known for: mysql 5.6.51.", false},
		"member of a cluster":      {"db_instance", estate{dbs: db("aurora-mysql", "8.0.mysql_aurora.3.08.0"), dbVersions: dates}, "", "", false},
		"cluster with its suffix":  {"db_cluster", estate{groups: `{"db_cluster_identifier":"c","engine":"aurora-mysql","engine_version":"8.0.mysql_aurora.3.08.0"}`, dbVersions: dates}, "2027-01-01 9 standard support ends" + charged, "", false},
		"dead runtime":             {"function", estate{funcs: `{"name":"f","runtime":"python3.7"}`}, "2023-12-04 -1115 AWS no longer patches the runtime, updates to the function are blocked from 2027-08-31", "Lambda dates come from", false},
		"living runtime":           {"function", estate{funcs: `{"name":"f","runtime":"python3.13"}`}, "", "Lambda dates come from", false},
		"runtime nobody knows":     {"function", estate{funcs: `{"name":"f","runtime":"python9.1"}`}, "", "No support date known for: lambda python9.1.", false},
		"container image":          {"function", estate{funcs: `{"name":"f"},{"name":"g"}`}, "", "whose runtime bornage does not see: 2.", false},
	} {
		e := setup(t, tc.s.run)
		e.now = at("2026-12-23")
		rep, err := e.Expiring(t.Context(), pick(t, e, "lab-east"), []string{tc.kind}, 90)
		if err != nil {
			t.Fatal(name, err)
		}
		res := rep.Results[0]
		var got []string
		for _, r := range res.Records {
			got = append(got, fmt.Sprint(r.Get("date"), " ", r.Get("days_left"), " ", r.Get("why")))
		}
		if strings.Join(got, ", ") != tc.want || !strings.Contains(res.Note, tc.note) || (tc.note == "" && res.Note != "") || (len(res.NotChecked) > 0) != tc.notChecked {
			t.Errorf("%s:\n got %q %q %v %+v\nwant %q %q", name, got, res.Note, res.NotChecked, res.Sources, tc.want, tc.note)
		}
	}
}

func TestExpiringEstate(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	e.now = at("2026-12-23")
	rep, err := e.Expiring(t.Context(), pick(t, e, "lab-east"), nil, 365)
	if err != nil || rep.Failed() || len(rep.Results[0].NotChecked) > 0 {
		t.Fatal(err, rep)
	}
	var got []string
	for _, r := range rep.Results[0].Records { // the most urgent one comes first
		got = append(got, fmt.Sprint(r.Get("type"), " ", r.Get("date")))
	}
	if want := "certificate 2026-03-26, function 2027-05-30, eks_cluster 2027-12-02, eks_nodegroup 2027-12-02"; strings.Join(got, ", ") != want {
		t.Error(got)
	}
	for _, within := range []int{-1, 3651} {
		if _, err := e.Expiring(t.Context(), pick(t, e, "lab-east"), nil, within); !errors.Is(err, ErrWithin) {
			t.Error("accepted", within)
		}
	}
	if _, err := e.Expiring(t.Context(), pick(t, e, "lab-east"), []string{"volume"}, 90); !errors.Is(err, ErrType) {
		t.Error("accepted a type it cannot judge")
	}
}
