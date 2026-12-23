package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/fixture"
	"github.com/caiolombello/bornage/internal/fixture/fixturetest"
	"github.com/caiolombello/bornage/internal/report"
)

func TestRoles(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	rep, err := e.Inventory(t.Context(), pick(t, e, "lab-east"), Inventory{Operation: roleDetails, Fields: []string{"*"}})
	if err != nil || rep.Failed() {
		t.Fatal(err, rep)
	}
	want := map[string]string{
		"bastion-admin":  "[AdministratorAccess] [AdministratorAccess] false false", // AWS managed
		"checkout":       "[everything queues] [everything] false true",             // one statement instead of a list
		"thumbnails":     "[] [] true false",                                        // inline, the second of two
		"receipts":       "[was-everything] [] false false",                         // an old version, and a condition
		"storefront-web": "[] [] true false",                                        // what a workload in the cluster uses
		"platform":       "[AmazonEKSClusterPolicy] [] false false",
	}
	for _, r := range rep.Results[0].Records {
		name := r.Get("role_name").(string)
		if got := fmt.Sprint(r.Get("policy_names"), " ", r.Get("full_access_policies"), " ", r.Get("full_access_inline"), " ", r.Get("permissions_boundary")); got != want[name] {
			t.Errorf("%s: got %s, want %s", name, got, want[name])
		}
		delete(want, name)
	}
	if len(want) > 0 {
		t.Error("missing", want)
	}
	if data, _ := json.Marshal(rep); strings.Contains(string(data), fixture.Secret) || strings.Contains(string(data), "among") {
		t.Error("leaked a dropped field")
	}
}

// The list that a field is compared with comes from AWS like everything else.
func TestAmongNeedsAList(t *testing.T) {
	for among, want := range map[string]string{`["arn:aws:iam::111111111111:policy/a"]`: "[a]", `[]`: "[]", `null`: "invalid_response", `"x"`: "invalid_response", `[7,null]`: "[]"} {
		e := setup(t, func(_ context.Context, _ string, a ...string) ([]byte, string) {
			if slices.Contains(a, "sts") {
				return []byte(caller), ""
			}
			return []byte(`{"rows":[{"_owner":"arn:aws:iam::111111111111:role/r","role_name":"arn:aws:iam::111111111111:role/r","full_access_policies":["arn:aws:iam::111111111111:policy/a","arn:aws:iam::111111111111:policy/b"]}],"more":false,"among_full_access_policies":` + among + `}`), ""
		})
		rep, err := e.Inventory(t.Context(), pick(t, e, "lab-east"), Inventory{Operation: roleDetails, Fields: []string{"full_access_policies"}})
		if err != nil {
			t.Fatal(err)
		}
		got := code(rep.Results[0])
		if got == "" {
			got = fmt.Sprint(rep.Results[0].Records[0].Get("full_access_policies"))
		}
		if got != want {
			t.Errorf("%s: got %s, want %s", among, got, want)
		}
	}
}

// A value that is no name must reach the validation, not vanish.
func TestAmongKeepsWhatIsOdd(t *testing.T) {
	rows := []map[string]any{{"full_access_policies": []any{"a", "b", json.Number("7")}}}
	op := catalog.Find(roleDetails)
	if !narrow([]byte(`{"among_full_access_policies":["a"]}`), rows, allFields(op)) || fmt.Sprint(rows[0]["full_access_policies"]) != "[a 7]" {
		t.Error(rows)
	}
}

// failing lets one operation fail and passes the others on.
func failing(operation, with string) Runner {
	return func(ctx context.Context, name string, a ...string) ([]byte, string) {
		if strings.Contains(strings.Join(a, " "), operation) {
			return nil, with
		}
		return Execute(ctx, name, a...)
	}
}

// Without the optional permissions every command works and says what it did
// not read. Any other failure of the same reads is still a failure.
func TestOptionalReads(t *testing.T) {
	fixturetest.Install(t)
	idle := "compute-optimizer get-idle-recommendations"
	for _, tc := range []struct {
		command, operation, code string
		failed                   bool
		note                     string
	}{
		{"trace", roleDetails, "access_denied", false, "bornage policy --optional"},
		{"trace", roleDetails, "throttled", true, ""},
		{"trace", "rds describe-db-instances", "access_denied", true, ""},
		{"exposed", roleDetails, "access_denied", false, "bornage policy --optional"},
		{"exposed", roleDetails, "session_expired", true, ""},
		{"unused", idle, "access_denied", false, "bornage policy --optional"},
		{"unused", idle, "not_enabled", false, "has not turned it on"},
		{"unused", idle, "throttled", true, ""},
		{"aws", roleDetails, "access_denied", true, ""},
		{"aws", idle, "not_enabled", true, ""},
	} {
		e := setup(t, failing(tc.operation, tc.code))
		targets := pick(t, e, "lab-east")
		var rep report.Report
		var err error
		switch tc.command {
		case "trace":
			rep, err = e.Trace(t.Context(), targets, Trace{ID: "function/thumbnails", Depth: 1})
		case "exposed":
			rep, err = e.Exposed(t.Context(), targets, nil)
		case "unused":
			rep, err = e.Unused(t.Context(), targets, nil)
		case "aws":
			rep, err = e.Inventory(t.Context(), targets, Inventory{Operation: tc.operation})
		}
		if err != nil {
			t.Fatal(err)
		}
		res := rep.Results[0]
		if rep.Failed() != tc.failed || (tc.note != "") != strings.Contains(res.Note, "was not read") || !strings.Contains(res.Note, tc.note) {
			t.Errorf("%+v: failed %v, note %q", tc, rep.Failed(), res.Note)
		}
		// Only a real failure, or asking for the type, makes the report partial.
		if tc.command == "unused" {
			named, err := e.Unused(t.Context(), targets, []string{"idle"})
			if err != nil || (len(res.NotChecked) > 0) != tc.failed || !slices.Equal(named.Results[0].NotChecked, []string{"idle"}) {
				t.Error(tc, res.NotChecked, named.Results[0].NotChecked)
			}
		}
		if strings.Contains(res.Note, "  ") || regexp.MustCompile(`\.[A-Z]`).MatchString(res.Note) || strings.TrimSpace(res.Note) != res.Note {
			t.Errorf("sentences run together: %q", res.Note)
		}
		if tc.command == "trace" && tc.operation == roleDetails && fmt.Sprint(listed(res)["role"]) != "[thumbnails]" {
			t.Error("the name of the role is known from the function", listed(res))
		}
	}
}

func TestTraceRoles(t *testing.T) {
	fixturetest.Install(t)
	lab := fixture.Accounts["lab"]
	host := fixture.ID(lab, "i-", "bastion")
	for _, tc := range []struct{ id, denied, want string }{
		{host, "", "references role bastion-admin"},
		{host, "yes", "references subnet " + fixture.ID(lab, "subnet-", "public-a")},
		{"role/bastion-admin", "", "referenced_by instance " + host},
		{"role/thumbnails", "", "referenced_by function thumbnails"},
		{"role/platform", "", "referenced_by eks_cluster platform"},
		{"role/platform-nodes", "", "referenced_by eks_nodegroup platform/general"},
		{"thumbnails", "", "references role thumbnails"}, // the function, not the role of the same name
		{"nobody", "", "not_found"},
		{"nobody", "yes", "search_incomplete"}, // it can be a role that was not read
		{"role/nobody", "yes", "search_incomplete"},
		{"deploy-role-0a1b2c3d", "yes", "search_incomplete"}, // looks like an ID, but of no type
		{"function/nobody", "yes", "not_found"},
		{"sg-00000000", "yes", "not_found"},
		{"eipalloc-00000000000000000", "yes", "not_found"},
	} {
		run := Execute
		if tc.denied != "" {
			run = failing(roleDetails, "access_denied")
		}
		e := setup(t, run)
		rep, err := e.Trace(t.Context(), pick(t, e, "lab-east"), Trace{ID: tc.id, Depth: 1})
		if err != nil {
			t.Fatal(err)
		}
		got := []string{code(rep.Results[0])}
		for _, r := range rep.Results[0].Records {
			got = append(got, fmt.Sprint(r.Get("direction"), " ", r.Get("type"), " ", r.Get("id")))
		}
		if tc.id == host && tc.denied != "" && slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "references") && !strings.Contains(s, "-") }) {
			t.Error("a role that was not read has an edge", got)
		}
		if !slices.Contains(got, tc.want) {
			t.Errorf("%s: got %q, want %q", tc.id, got, tc.want)
		}
	}
}

func TestExposedRoles(t *testing.T) {
	fixturetest.Install(t)
	run := func(r Runner) map[string]string {
		e := setup(t, r)
		rep, err := e.Exposed(t.Context(), pick(t, e, "lab-east"), nil)
		if err != nil || rep.Failed() {
			t.Fatal(err, rep)
		}
		out := map[string]string{}
		for _, r := range rep.Results[0].Records {
			out[r.Get("type").(string)] += fmt.Sprint(r.Get("role"), " ", r.Get("role_access"), ",")
		}
		return out
	}
	got := run(Execute)
	for kind, want := range map[string]string{"instance": "bastion-admin full,", "load_balancer_target": "checkout full_within_boundary,checkout full_within_boundary,",
		"function": "thumbnails full,", "bucket": "<nil> <nil>,", "load_balancer": "<nil> <nil>,", "eks_cluster": "<nil> <nil>,"} {
		if got[kind] != want {
			t.Errorf("%s: got %q, want %q", kind, got[kind], want)
		}
	}
	// Not knowing must not look like an answer.
	got = run(failing(roleDetails, "access_denied"))
	if got["instance"] != "<nil> <nil>," || got["function"] != "thumbnails <nil>," {
		t.Error(got)
	}
}

// Not only instances answer behind a load balancer.
func TestRoleOfATargetFunction(t *testing.T) {
	x := &exposure{access: map[string]string{"r": fullAccess}, g: &graph{out: map[node][]edge{{"function", "f"}: {{to: node{"role", "r"}}}}}}
	for id, want := range map[string]string{"f": "r full", "g": "<nil> <nil>"} {
		r := x.withRole(reachable("load_balancer_target", id, nil, "", reach{}))
		if got := fmt.Sprint(r.Get("role"), " ", r.Get("role_access")); got != want {
			t.Errorf("%s: got %s, want %s", id, got, want)
		}
	}
}

func TestRoleAccess(t *testing.T) {
	face := `{"network_interface_id":"eni-00000001","subnet_id":"subnet-00000001","attached_instance_id":"i-00000001","security_group_ids":["sg-00000001"],"public_ips":["203.0.113.1"]}`
	for name, tc := range map[string]struct{ profile, role, want string }{
		"full":          {`"arn:aws:iam::111111111111:instance-profile/p"`, `"full_access_policies":["arn:aws:iam::111111111111:policy/x"]`, "r full"},
		"inline":        {`"arn:aws:iam::111111111111:instance-profile/p"`, `"full_access_inline":true`, "r full"},
		"inline, bound": {`"arn:aws:iam::111111111111:instance-profile/p"`, `"full_access_inline":true,"permissions_boundary":true`, "r full_within_boundary"},
		"bound, less":   {`"arn:aws:iam::111111111111:instance-profile/p"`, `"permissions_boundary":true`, "r not_full"},
		"other profile": {`"arn:aws:iam::111111111111:instance-profile/q"`, `"full_access_inline":true`, "<nil> <nil>"},
		"no profile":    {"null", `"full_access_inline":true`, "<nil> <nil>"},
	} {
		res := exposedIn(t, estate{"ec2 describe-network-interfaces": face, "ec2 describe-subnets": `{"subnet_id":"subnet-00000001","vpc_id":"vpc-00000001"}`,
			"ec2 describe-security-groups": `{"group_id":"sg-00000001","owner_id":"111111111111","world_open_ports":["all"]}`,
			"ec2 describe-route-tables":    `{"route_table_id":"rtb-00000001","vpc_id":"vpc-00000001","main":true,"internet_gateway_ids":["igw-00000001"]}`,
			"ec2 describe-instances":       `{"instance_id":"i-00000001","iam_instance_profile_arn":` + tc.profile + `}`,
			roleDetails:                    `{"_owner":"arn:aws:iam::111111111111:role/r","role_name":"arn:aws:iam::111111111111:role/r","instance_profile_arns":["arn:aws:iam::111111111111:instance-profile/p"],` + tc.role + `}`}, "instance")
		if len(res.Records) != 1 {
			t.Fatal(name, res.Records)
		}
		if got := fmt.Sprint(res.Records[0].Get("role"), " ", res.Records[0].Get("role_access")); got != tc.want {
			t.Errorf("%s: got %s, want %s", name, got, tc.want)
		}
		if explained := strings.Contains(res.Note, "role_access"); explained != (tc.want != "<nil> <nil>") {
			t.Error(name, res.Note)
		}
	}
}

func unusedIn(t *testing.T, s estate, types ...string) report.Result {
	t.Helper()
	e := setup(t, s.run)
	rep, err := e.Unused(t.Context(), pick(t, e, "lab-east"), types)
	if err != nil || rep.Results[0].Error != nil {
		t.Fatal(err, code(rep.Results[0]))
	}
	return rep.Results[0]
}

func TestStopped(t *testing.T) {
	const (
		host    = `{"instance_id":"i-00000001","name":"box","instance_state":"stopped","state_changed_at":"User initiated (2026-10-05 18:30:00 GMT)"}`
		disk    = `{"volume_id":"vol-00000001","volume_type":"gp3","size":100,"attached_instance_ids":["i-00000001"]}`
		shared  = `{"volume_id":"vol-00000002","volume_type":"io2","size":100,"attached_instance_ids":["i-00000001","i-00000002"]}`
		odd     = `{"volume_id":"vol-00000003","volume_type":"gp9","size":100,"attached_instance_ids":["i-00000001"]}`
		other   = `{"volume_id":"vol-00000004","volume_type":"gp3","size":100,"attached_instance_ids":["i-00000002"]}`
		ip      = `{"allocation_id":"eipalloc-00000001","associated":true,"instance_id":"i-00000001"}`
		db      = `{"_owner":"arn:aws:rds:us-east-1:111111111111:db:a","db_instance_identifier":"a","status":"stopped","engine":"mysql","multi_az":false,"storage_type":"gp3","allocated_storage":100}`
		cluster = `{"_owner":"arn:aws:rds:us-east-1:111111111111:cluster:c","db_cluster_identifier":"c","status":"stopped","engine":"aurora-mysql"}`
	)
	with := func(row string, pairs ...string) string { return strings.NewReplacer(pairs...).Replace(row) }
	hosts, volumes, addresses, databases, clusters := "ec2 describe-instances", "ec2 describe-volumes", "ec2 describe-addresses", "rds describe-db-instances", "rds describe-db-clusters"
	for name, tc := range map[string]struct {
		s          estate
		want       string
		notChecked string
	}{
		"volume and address":      {estate{hosts: host, volumes: disk + "," + other, addresses: ip}, "stopped_instance i-00000001 box 11.65 stopped since 2026-10-05", ""},
		"nothing attached":        {estate{hosts: host}, "stopped_instance i-00000001 box 0 stopped since 2026-10-05", ""},
		"no date":                 {estate{hosts: with(host, "User initiated (2026-10-05 18:30:00 GMT)", "")}, "stopped_instance i-00000001 box 0 stopped", ""},
		"running":                 {estate{hosts: with(host, `"stopped"`, `"running"`), volumes: disk}, "", ""},
		"volume of two instances": {estate{hosts: host, volumes: disk + "," + shared}, "stopped_instance i-00000001 box <nil> stopped since 2026-10-05", ""},
		"volume without a price":  {estate{hosts: host, volumes: disk + "," + odd}, "stopped_instance i-00000001 box <nil> stopped since 2026-10-05", ""},
		"volumes denied":          {estate{hosts: host, volumes: "!access_denied", addresses: ip}, "stopped_instance i-00000001 box <nil> stopped since 2026-10-05", ""},
		"volumes stop early":      {estate{hosts: host, volumes: "+" + disk}, "stopped_instance i-00000001 box <nil> stopped since 2026-10-05", ""},
		"addresses denied":        {estate{hosts: host, volumes: disk, addresses: "!access_denied"}, "stopped_instance i-00000001 box <nil> stopped since 2026-10-05", ""},
		"instances denied":        {estate{hosts: "!access_denied"}, "", "stopped_instance"},
		"database":                {estate{databases: db}, "stopped_database a mysql 11.5 stopped, AWS starts it again after 7 days", ""},
		"database in two zones":   {estate{databases: with(db, "false", "true")}, "stopped_database a mysql 23 stopped, AWS starts it again after 7 days", ""},
		"running database":        {estate{databases: with(db, "stopped", "available")}, "", ""},
		"cluster and its member":  {estate{databases: with(db, `"multi_az"`, `"db_cluster_identifier":"c","multi_az"`), clusters: cluster}, "stopped_database c aurora-mysql <nil> stopped cluster, AWS starts it again after 7 days", ""},
		"clusters denied":         {estate{databases: db, clusters: "!access_denied"}, "stopped_database a mysql 11.5 stopped, AWS starts it again after 7 days", "stopped_database"},
		"both denied, named once": {estate{databases: "!access_denied", clusters: "!access_denied"}, "", "stopped_database"},
	} {
		res := unusedIn(t, tc.s, "stopped_instance", "stopped_database")
		var got []string
		for _, r := range res.Records {
			got = append(got, fmt.Sprint(r.Get("type"), " ", r.Get("id"), " ", r.Get("name"), " ", r.Get("monthly_usd"), " ", r.Get("why")))
		}
		if strings.Join(got, ", ") != tc.want || strings.Join(res.NotChecked, " ") != tc.notChecked {
			t.Errorf("%s:\n got %q %v\nwant %q %v", name, got, res.NotChecked, tc.want, tc.notChecked)
		}
		if strings.Contains(res.Note, "For a stopped instance") != (len(got) > 0) {
			t.Error(name, res.Note)
		}
	}
}

func TestIdle(t *testing.T) {
	row := func(arn, saving, days string) string {
		return `{"_owner":"111111111111","resource_arn":"` + arn + `","resource_type":"EBSVolume","finding":"Idle","monthly_savings_usd":` + saving + `,"look_back_days":` + days + `}`
	}
	const at = "arn:aws:ec2:us-east-1:111111111111:"
	s := estate{"ec2 describe-volumes": `{"volume_id":"vol-00000001","volume_type":"gp3","size":100,"attached_instance_ids":null}`,
		"compute-optimizer get-idle-recommendations": strings.Join([]string{row(at+"volume/vol-00000001", "8", "14"), row(at+"volume/vol-00000002", "5.004", "14.0"),
			row(at+"volume/vol-00000003", "null", "null"), row("arn:aws:ec2:eu-west-1:111111111111:volume/vol-00000004", "9", "14")}, ",")}
	res := unusedIn(t, s)
	var got []string
	for _, r := range res.Records {
		if r.Get("type") == "idle" {
			got = append(got, fmt.Sprint(r.Get("id").(string)[len(at):], " ", r.Get("name"), " ", r.Get("monthly_usd"), " ", r.Get("why")))
		}
	}
	// Left out: one that is listed as an unattached volume, and another Region.
	want := []string{"volume/vol-00000003 EBSVolume <nil> AWS Compute Optimizer found it idle", "volume/vol-00000002 EBSVolume 5 AWS Compute Optimizer found it idle over 14 days"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
	if *res.MonthlyUSD != 8 || !strings.Contains(res.Note, "estimates $5.00.") || strings.Contains(res.Note, "No price is known") {
		t.Error(*res.MonthlyUSD, res.Note)
	}
	// A name says nothing about another type: the load balancer is not the service.
	res = unusedIn(t, estate{"elbv2 describe-load-balancers": `{"name":"search","type":"network"}`,
		"compute-optimizer get-idle-recommendations": row("arn:aws:ecs:us-east-1:111111111111:service/shop/search", "8", "14") + "," + row("arn:aws:rds:us-east-1:111111111111:db:a", "8", "14"),
		"rds describe-db-instances":                  `{"_owner":"arn:aws:rds:us-east-1:111111111111:db:a","db_instance_identifier":"a","status":"stopped"}`})
	if got := fmt.Sprint(listed(res)); got != "map[idle:[arn:aws:ecs:us-east-1:111111111111:service/shop/search] load_balancer:[search] stopped_database:[a]]" {
		t.Error(got)
	}
	// Alone, there is no other type to repeat.
	if res := unusedIn(t, s, "idle"); res.Reads != 1 || res.Matched != 3 || *res.MonthlyUSD != 0 {
		t.Error(res.Reads, res.Matched, *res.MonthlyUSD)
	}
}

// More items than one answer holds must show up as a cut list.
func TestIdleSaysWhenItIsCut(t *testing.T) {
	op := catalog.Find("compute-optimizer get-idle-recommendations")
	if got := Projection(op, []*catalog.Field{op.Key()}); !strings.Contains(got, "more:nextToken!=`null`") {
		t.Error(got)
	}
}
