package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/fixture"
	"github.com/caiolombello/bornage/internal/fixture/fixturetest"
	"github.com/caiolombello/bornage/internal/report"
)

func TestExposed(t *testing.T) {
	fixturetest.Install(t)
	e := setup(t, Execute)
	lab := fixture.Accounts["lab"]
	rep, err := e.Exposed(t.Context(), pick(t, e, "lab-east", "demo-west"), nil)
	if err != nil || rep.Failed() || len(rep.Results) != 2 || rep.Results[1].Matched != rep.Results[0].Matched {
		t.Fatal(err, rep)
	}
	res := rep.Results[0]
	// What is left out: a bucket with its own block, a private and an encrypted
	// snapshot, a database without a route, a URL behind IAM, a finding that is
	// not public, and one that repeats the bucket.
	want := map[string][]string{
		"bucket": {"shop-assets.us-east-1"}, "snapshot": {fixture.ID(lab, "snap-", "workshop")}, "image": {fixture.ID(lab, "ami-", "workshop")},
		"db_snapshot": {"reporting-demo"}, "instance": {fixture.ID(lab, "i-", "bastion")}, "load_balancer": {"storefront"},
		"load_balancer_target": {fixture.ID(lab, "i-", "checkout-02"), fixture.ID(lab, "i-", "checkout-01")},
		"function":             {"arn:aws:lambda:us-east-1:111111111111:function:thumbnails"}, "eks_cluster": {"platform"}, "resource_policy": {"arn:aws:sqs:us-east-1:111111111111:inbox"},
	}
	a, _ := json.Marshal(listed(res))
	b, _ := json.Marshal(want)
	if string(a) != string(b) || len(res.NotChecked) > 0 || res.Note != exposedNote+accessNote {
		t.Errorf("got %s %v\nwant %s", a, res.NotChecked, b)
	}
	if data, _ := json.Marshal(rep); strings.Contains(string(data), fixture.Secret) {
		t.Error("leaked a dropped field")
	}
	for _, bad := range [][]string{{"volume"}, {"bucket", "bucket"}, {""}} {
		if _, err := e.Exposed(t.Context(), pick(t, e, "lab-east"), bad); !errors.Is(err, ErrType) {
			t.Error("accepted", bad, err)
		}
	}
}

// estate answers from tables of rows, so a test can set up one situation.
type estate map[string]string // operation, or operation and bucket, to rows or !code

func (s estate) run(_ context.Context, _ string, a ...string) ([]byte, string) {
	if slices.Contains(a, "sts") {
		return []byte(caller), ""
	}
	at := slices.Index(a, "--no-cli-auto-prompt") + 1
	name := a[at] + " " + a[at+1]
	answer, ok := s[name]
	if i := max(slices.Index(a, "--bucket"), slices.Index(a, "--target-group-arn")); i > 0 {
		if own, found := s[name+" "+a[i+1]]; found {
			answer, ok = own, true
		}
	}
	if code, failed := strings.CutPrefix(answer, "!"); failed {
		return nil, code
	}
	if !ok {
		answer = ""
	}
	if strings.HasPrefix(a[len(a)-1], "{ids:") {
		return []byte(`{"ids":[` + s[name+" ids"] + `],"more":false}`), ""
	}
	more, cut := strings.CutPrefix(answer, "+")
	return fill(a[len(a)-1], more, cut), ""
}

func every() (out []*catalog.Op) {
	for _, list := range [][]catalog.Op{catalog.Ops, catalog.Lookups} {
		for i := range list {
			out = append(out, &list[i])
		}
	}
	return out
}

// fill adds a null for every projected field that a row does not set.
func fill(projection, rows string, more bool) []byte {
	var list []map[string]any
	if err := json.Unmarshal([]byte("["+rows+"]"), &list); err != nil {
		panic(err)
	}
	for i := range list {
		row := map[string]any{"_owner": "111111111111"}
		for _, op := range every() {
			if Projection(op, allFields(op)) == projection || Projection(op, graphFields(op)) == projection {
				for _, f := range op.Fields {
					if f.Arg == "" {
						row[f.Name] = nil
					}
				}
			}
		}
		for k, v := range list[i] {
			row[k] = v
		}
		list[i] = row
	}
	among := []any{} // everything a row names passes
	for _, row := range list {
		if names, ok := row["full_access_policies"].([]any); ok {
			among = append(among, names...)
		}
	}
	var out any = map[string]any{"rows": list, "more": more, "among_full_access_policies": among}
	if list == nil {
		out = map[string]any{"rows": []any{}, "more": more, "among_full_access_policies": among}
	}
	if strings.HasPrefix(projection, "{rows:Reservations") {
		out = map[string]any{"rows": []any{map[string]any{"_owner": "111111111111", "_items": list}}, "more": more}
	}
	data, _ := json.Marshal(out)
	return data
}

func exposedIn(t *testing.T, s estate, types ...string) report.Result {
	t.Helper()
	allowed := map[string]bool{} // what `bornage policy --exposed` covers
	for _, op := range ExposedOperations() {
		allowed[op.Name()] = true
		for _, step := range op.Steps {
			allowed[op.Service+" "+step.Command] = true
		}
	}
	e := setup(t, func(ctx context.Context, bin string, a ...string) ([]byte, string) {
		if at := slices.Index(a, "--no-cli-auto-prompt") + 1; !slices.Contains(a, "sts") && !allowed[a[at]+" "+a[at+1]] {
			t.Errorf("%s %s is not in the policy", a[at], a[at+1])
		}
		return s.run(ctx, bin, a...)
	})
	rep, err := e.Exposed(t.Context(), pick(t, e, "lab-east"), types)
	if err != nil || rep.Results[0].Error != nil {
		t.Fatal(err, code(rep.Results[0]))
	}
	return rep.Results[0]
}

const (
	off    = `{"ignore_public_acls":false,"restrict_public_buckets":false}`
	on     = `{"ignore_public_acls":true,"restrict_public_buckets":true}`
	public = `{"is_public":true}`
	grants = `{"everyone_permissions":["READ"],"any_aws_account_permissions":null}`
)

func TestExposedBuckets(t *testing.T) {
	account, bucket, policy, acl := "s3control get-public-access-block", bucketBlock, bucketPolicy, bucketACL
	base := func(more estate) estate {
		s := estate{"s3api list-buckets": `{"name":"a"},{"name":"b"}`, "s3api list-buckets ids": `"a","b"`, account: "!unset", bucket: "!unset", policy: "!unset", acl: `{}`}
		for k, v := range more {
			s[k] = v
		}
		return s
	}
	for name, tc := range map[string]struct {
		s       estate
		want    string
		checked bool
		reads   int
	}{
		"nothing is set":                    {base(nil), "", true, 5},
		"no block anywhere, public policy":  {base(estate{policy + " a": public}), "a: public through bucket policy", true, 5},
		"no block anywhere, access list":    {base(estate{acl + " b": grants}), "b: public through access list for everyone", true, 5},
		"both ways":                         {base(estate{policy + " a": public, acl + " a": grants}), "a: public through bucket policy and access list for everyone", true, 5},
		"any AWS account":                   {base(estate{acl + " a": `{"any_aws_account_permissions":["WRITE"]}`}), "a: public through access list for any AWS account", true, 5},
		"the account blocks everything":     {base(estate{account: on, policy: public, acl: grants}), "", true, 2},
		"the bucket blocks everything":      {base(estate{account: off, bucket + " a": on, policy + " a": public, acl + " a": grants}), "", true, 5},
		"the account ignores access lists":  {base(estate{account: `{"ignore_public_acls":true}`, policy + " a": public, acl: grants}), "a: public through bucket policy", true, 5},
		"the account restricts policies":    {base(estate{account: `{"restrict_public_buckets":true}`, policy: public, acl + " b": grants}), "b: public through access list for everyone", true, 5},
		"the account setting is denied":     {base(estate{account: "!access_denied", policy: public}), "", false, 2},
		"the list is denied":                {base(estate{"s3api list-buckets": "!access_denied"}), "", false, 2},
		"one bucket denies its block":       {base(estate{bucket + " a": "!access_denied", policy: public}), "b: public through bucket policy", false, 5},
		"one bucket denies its policy":      {base(estate{policy + " a": "!access_denied", policy + " b": public}), "b: public through bucket policy", false, 5},
		"every policy is denied":            {base(estate{policy: "!access_denied"}), "", false, 5},
		"a bucket is deleted meanwhile":     {base(estate{bucket + " a": "!gone", policy: public}), "b: public through bucket policy", true, 5},
		"throttled, so nothing is complete": {base(estate{acl: "!throttled", policy + " a": public}), "a: public through bucket policy", false, 5},
	} {
		res := exposedIn(t, tc.s, "bucket")
		var got []string
		for _, r := range res.Records {
			got = append(got, fmt.Sprint(r.Get("id"), ": ", r.Get("why")))
		}
		if strings.Join(got, ", ") != tc.want || (len(res.NotChecked) == 0) != tc.checked || res.Reads != tc.reads {
			t.Errorf("%s: got %q, not checked %v, %d reads", name, got, res.NotChecked, res.Reads)
		}
	}
}

func TestExposedNetwork(t *testing.T) {
	const (
		eni    = `{"network_interface_id":"eni-00000001","subnet_id":"subnet-00000001","attached_instance_id":"i-00000001","security_group_ids":["sg-00000001"],"public_ips":["203.0.113.1"],"ipv6_addresses":["2001:db8::1"]}`
		sg     = `{"group_id":"sg-00000001","group_name":"web","owner_id":"111111111111","world_open_ports":["tcp/22"],"world_open_ports_ipv6":["tcp/80"]}`
		subnet = `{"subnet_id":"subnet-00000001","vpc_id":"vpc-00000001"}`
		igw4   = `{"route_table_id":"rtb-00000001","vpc_id":"vpc-00000001","main":true,"internet_gateway_ids":["igw-00000001"]}`
		igw6   = `{"route_table_id":"rtb-00000001","vpc_id":"vpc-00000001","main":true,"internet_gateway_ids":["igw-00000001"],"ipv6_internet_gateway_ids":["igw-00000001"]}`
		noIGW  = `{"route_table_id":"rtb-00000001","vpc_id":"vpc-00000001","main":true}`
		faces  = "ec2 describe-network-interfaces"
		groups = "ec2 describe-security-groups"
		tables = "ec2 describe-route-tables"
	)
	with := func(row string, pairs ...string) string { return strings.NewReplacer(pairs...).Replace(row) }
	base := func(more estate) estate {
		s := estate{faces: eni, groups: sg, "ec2 describe-subnets": subnet, tables: igw4, "ec2 describe-instances": `{"instance_id":"i-00000001","name":"box"}`}
		for k, v := range more {
			s[k] = v
		}
		return s
	}
	const quiet = "security_group sg-00000001 [tcp/22 tcp/80] <nil>"
	db := `{"db_instance_identifier":"orders","publicly_accessible":true,"port":5432,"subnet_ids":["subnet-00000001"],"security_group_ids":["sg-00000001"]}`
	lb := `{"name":"front","scheme":"internet-facing","subnet_ids":["subnet-00000001"],"security_group_ids":["sg-00000001"]}`
	listeners := `{"listener_arn":"arn:aws:elasticloadbalancing:us-east-1:111111111111:listener/app/front/1/1","load_balancer_name":"front","port":22,"protocol":"TCP"},
		{"listener_arn":"arn:aws:elasticloadbalancing:us-east-1:111111111111:listener/app/front/1/2","load_balancer_name":"front","port":443,"protocol":"HTTPS"},
		{"listener_arn":"arn:aws:elasticloadbalancing:us-east-1:111111111111:listener/app/front/1/3","load_balancer_name":"front","port":53,"protocol":"TCP_UDP"}`
	all := []string{"instance", "network_interface", "db_instance", "load_balancer", "security_group"}
	for name, tc := range map[string]struct {
		s          estate
		want       string
		notChecked string
	}{
		"IPv4 only":                       {base(nil), "instance i-00000001 [tcp/22] [203.0.113.1]", ""},
		"IPv6 only":                       {base(estate{faces: with(eni, `["203.0.113.1"]`, "null"), tables: igw6}), "instance i-00000001 [tcp/80] [2001:db8::1]", ""},
		"both":                            {base(estate{tables: igw6}), "instance i-00000001 [tcp/22 tcp/80] [2001:db8::1 203.0.113.1]", ""},
		"IPv6 without its route":          {base(estate{faces: with(eni, `["203.0.113.1"]`, "null")}), quiet, ""},
		"no route":                        {base(estate{tables: noIGW}), quiet, ""},
		"no address":                      {base(estate{faces: with(eni, `["203.0.113.1"]`, "null", `["2001:db8::1"]`, "null")}), quiet, ""},
		"closed":                          {base(estate{groups: with(sg, `["tcp/22"]`, "null", `["tcp/80"]`, "null")}), "", ""},
		"instances are denied":            {base(estate{"ec2 describe-instances": "!access_denied"}), "instance i-00000001 [tcp/22] [203.0.113.1]", ""},
		"group of another account":        {base(estate{groups: with(sg, "sg-00000001", "sg-00000002", `"111111111111"`, `"222222222222"`)}), "", "instance security_group"},
		"route tables are denied":         {base(estate{tables: "!access_denied"}), "", "db_instance instance network_interface load_balancer security_group"},
		"route table is not visible":      {base(estate{tables: with(igw4, "vpc-00000001", "vpc-00000002")}), "", "instance security_group"},
		"interfaces are denied":           {base(estate{faces: "!access_denied"}), "", "instance network_interface security_group"},
		"interfaces stop early":           {base(estate{faces: "+" + eni}), "instance i-00000001 [tcp/22] [203.0.113.1]", "instance network_interface security_group"},
		"route tables stop early":         {base(estate{tables: "+" + igw4}), "", "db_instance instance network_interface load_balancer security_group"},
		"task with a public address":      {base(estate{faces: with(eni, `"i-00000001"`, "null")}), "network_interface eni-00000001 [tcp/22] [203.0.113.1]", ""},
		"database on a closed port":       {base(estate{faces: with(eni, `"i-00000001"`, `null,"managed_by":"amazon-rds"`), "rds describe-db-instances": db}), "", ""},
		"database on an open port":        {base(estate{faces: with(eni, `"i-00000001"`, `null,"managed_by":"amazon-rds"`), "rds describe-db-instances": db, groups: with(sg, "tcp/22", "tcp/5000-6000")}), "db_instance orders [tcp/5432] <nil>", ""},
		"database without a route":        {base(estate{"rds describe-db-instances": db, tables: noIGW}), quiet, ""},
		"databases are denied":            {base(estate{faces: with(eni, `"i-00000001"`, `null,"managed_by":"amazon-rds"`), "rds describe-db-instances": "!access_denied"}), "network_interface eni-00000001 [tcp/22] [203.0.113.1]", "db_instance"},
		"load balancer":                   {base(estate{faces: with(eni, `"i-00000001"`, `null,"managed_by":"amazon-elb"`), "elbv2 describe-load-balancers": lb, "elbv2 describe-load-balancers ids": `"arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/front/1"`, "elbv2 describe-listeners": listeners}), "load_balancer front [tcp/22] <nil>", ""},
		"network load balancer, no group": {base(estate{faces: "", "elbv2 describe-load-balancers": with(lb, `["sg-00000001"]`, "null"), "elbv2 describe-load-balancers ids": `"arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/net/front/1"`, "elbv2 describe-listeners": listeners}), "load_balancer front [tcp/22 tcp/443 tcp/53 udp/53] <nil>, " + quiet, ""},
		"classic load balancer":           {base(estate{faces: with(eni, `"i-00000001"`, `null,"managed_by":"amazon-elb"`)}), "network_interface eni-00000001 [tcp/22] [203.0.113.1]", ""},
	} {
		res := exposedIn(t, tc.s, all...)
		var got []string
		for _, r := range res.Records {
			got = append(got, fmt.Sprint(r.Get("type"), " ", r.Get("id"), " ", r.Get("ports"), " ", r.Get("public_ips")))
		}
		if strings.Join(got, ", ") != tc.want || strings.Join(res.NotChecked, " ") != tc.notChecked {
			t.Errorf("%s:\n got %q, not checked %v\nwant %q, not checked %v", name, strings.Join(got, ", "), res.NotChecked, tc.want, tc.notChecked)
		}
	}
}

func TestExposedTargets(t *testing.T) {
	arn := func(kind, name string) string {
		return `"arn:aws:elasticloadbalancing:us-east-1:111111111111:` + kind + name + `/1"`
	}
	const lbs, groups, health = "elbv2 describe-load-balancers", "elbv2 describe-target-groups", "elbv2 describe-target-health"
	open := `{"name":"front","scheme":"internet-facing","subnet_ids":["subnet-00000001"]},{"name":"inner","scheme":"internal","subnet_ids":["subnet-00000001"]}`
	group := func(name, protocol, lb string) string {
		return `{"target_group_name":"` + name + `","protocol":"` + protocol + `","vpc_id":"vpc-00000001","load_balancer_names":["` + lb + `"]}`
	}
	answer := func(rows ...string) estate {
		s := estate{lbs: open, lbs + " ids": arn("loadbalancer/net/", "front") + "," + arn("loadbalancer/app/", "inner"),
			"elbv2 describe-listeners":  `{"listener_arn":"arn:aws:elasticloadbalancing:us-east-1:111111111111:listener/net/front/1/1","load_balancer_name":"front","port":443,"protocol":"TCP"}`,
			"ec2 describe-subnets":      `{"subnet_id":"subnet-00000001","vpc_id":"vpc-00000001"}`,
			"ec2 describe-route-tables": `{"route_table_id":"rtb-00000001","vpc_id":"vpc-00000001","main":true,"internet_gateway_ids":["igw-00000001"]}`,
			"ec2 describe-instances":    `{"instance_id":"i-00000001","name":"box"}`,
			"ec2 describe-network-interfaces": `{"network_interface_id":"eni-00000001","subnet_id":"subnet-00000001","vpc_id":"vpc-00000001","private_ip_addresses":["10.0.0.4","10.0.0.5"]},
				{"network_interface_id":"eni-00000002","subnet_id":"subnet-00000001","vpc_id":"vpc-00000002","private_ip_addresses":["10.0.0.6"]}`,
			groups:          group("web", "TCP", "front") + "," + group("api", "HTTP", "inner"),
			groups + " ids": arn("targetgroup/", "web") + "," + arn("targetgroup/", "api")}
		for i := 0; i < len(rows); i += 2 {
			s[rows[i]] = rows[i+1]
		}
		return s
	}
	web, api := health+` arn:aws:elasticloadbalancing:us-east-1:111111111111:targetgroup/web/1`, health+` arn:aws:elasticloadbalancing:us-east-1:111111111111:targetgroup/api/1`
	for name, tc := range map[string]struct {
		s       estate
		want    string
		checked bool
	}{
		"instance":                     {answer(web, `{"instance_ids":["i-00000001"],"ports":["8080"]}`, api, `{"instance_ids":["i-00000002"]}`), "i-00000001 box [tcp/8080] front", true},
		"two ports":                    {answer(web, `{"instance_ids":["i-00000001"],"ports":["8080","8081"]}`), "i-00000001 box <nil> front", true},
		"function":                     {answer(web, `{"function_names":["orders"]}`), "orders <nil> <nil> front", true},
		"address of a task":            {answer(web, `{"ip_addresses":["10.0.0.5"],"ports":["80"]}`), "eni-00000001 10.0.0.5 [tcp/80] front", true},
		"address in another VPC":       {answer(web, `{"ip_addresses":["10.0.0.6"]}`), "10.0.0.6 <nil> <nil> front", true},
		"through an internal one":      {answer(web, `{"load_balancer_names":["inner"],"ports":["443"]}`, api, `{"instance_ids":["i-00000001"],"ports":["80"]}`), "i-00000001 box [tcp/80] inner, inner <nil> [tcp/443] front", true},
		"nothing registered":           {answer(web, `{}`), "", true},
		"health is denied":             {answer(web, "!access_denied"), "", false},
		"target groups are denied":     {answer(groups, "!access_denied"), "", false},
		"target groups stop early":     {answer(groups, "+"+group("web", "TCP", "front"), web, `{"instance_ids":["i-00000001"]}`), "i-00000001 box <nil> front", false},
		"load balancers are denied":    {answer(lbs, "!access_denied"), "", false},
		"interfaces are denied":        {answer("ec2 describe-network-interfaces", "!access_denied", web, `{"ip_addresses":["10.0.0.5"]}`), "10.0.0.5 <nil> <nil> front", true},
		"only internal load balancers": {answer(lbs, strings.ReplaceAll(open, "internet-facing", "internal"), web, `{"instance_ids":["i-00000001"]}`), "", true},
	} {
		res := exposedIn(t, tc.s, "load_balancer_target")
		var got []string
		for _, r := range res.Records {
			got = append(got, fmt.Sprint(r.Get("id"), " ", r.Get("name"), " ", r.Get("ports"), " ", strings.TrimPrefix(r.Get("why").(string), "behind open load balancer ")))
		}
		if strings.Join(got, ", ") != tc.want || (len(res.NotChecked) == 0) != tc.checked {
			t.Errorf("%s: got %q, not checked %v, %v", name, got, res.NotChecked, res.Sources)
		}
	}
}

func TestExposedSharing(t *testing.T) {
	const list, state = "ec2 describe-snapshots", "ec2 get-snapshot-block-public-access-state"
	const findings, analyzers = "accessanalyzer list-findings", "accessanalyzer list-analyzers"
	snap := `{"snapshot_id":"snap-00000001"}`
	found := `{"finding_id":"1","resource":"arn:aws:sqs:us-east-1:111111111111:inbox","resource_type":"AWS::SQS::Queue","is_public":true}`
	arn := `"arn:aws:access-analyzer:us-east-1:111111111111:analyzer/a"`
	for name, tc := range map[string]struct {
		kind       string
		s          estate
		found      int
		notChecked bool
	}{
		"shared snapshot":                 {"snapshot", estate{list: snap, state: `{"state":"unblocked"}`}, 1, false},
		"new sharing is blocked":          {"snapshot", estate{list: snap, state: `{"state":"block-new-sharing"}`}, 1, false},
		"all sharing is blocked":          {"snapshot", estate{list: snap, state: `{"state":"block-all-sharing"}`}, 0, false},
		"the setting is denied":           {"snapshot", estate{list: snap, state: "!access_denied"}, 0, true},
		"no analyzer":                     {"resource_policy", estate{}, 0, true},
		"analyzer for unused access only": {"resource_policy", estate{analyzers: `{"name":"a","type":"ACCOUNT_UNUSED_ACCESS","status":"ACTIVE"}`}, 0, true},
		"analyzer that failed":            {"resource_policy", estate{analyzers: `{"name":"a","type":"ACCOUNT","status":"FAILED"}`}, 0, true},
		"public queue, two findings": {"resource_policy", estate{analyzers: `{"name":"a","type":"ACCOUNT","status":"ACTIVE"}`, analyzers + " ids": arn,
			findings: found + "," + strings.Replace(found, `"1"`, `"2"`, 1)}, 1, false},
	} {
		res := exposedIn(t, tc.s, tc.kind)
		if len(res.Records) != tc.found || (len(res.NotChecked) > 0) != tc.notChecked {
			t.Errorf("%s: %v, not checked %v", name, res.Records, res.NotChecked)
		}
		if (tc.kind == "resource_policy" && tc.notChecked) != strings.Contains(res.Note, "Access Analyzer") {
			t.Errorf("%s: %s", name, res.Note)
		}
	}
}

func TestCovers(t *testing.T) {
	for _, tc := range []struct {
		entry, protocol string
		port            int
		want            bool
	}{
		{"all", "udp", 1, true}, {"tcp/22", "tcp", 22, true}, {"tcp/22", "tcp", 23, false}, {"tcp/22", "udp", 22, false}, {"tcp/0-65535", "tcp", 0, true},
		{"tcp/20-30", "tcp", 30, true}, {"tcp/20-30", "tcp", 31, false}, {"tcp/2", "tcp", 22, false}, {"icmp", "tcp", 8, false}, {"tcp", "tcp", 8, true}, {"tcp/x", "tcp", 0, false},
	} {
		if got := covers(tc.entry, tc.protocol, tc.port); got != tc.want {
			t.Error(tc, got)
		}
	}
}

// The policy for exposed must hold every read the rules name.
func TestExposedRulesNameRealOperations(t *testing.T) {
	ops := ExposedOperations()
	for _, r := range exposedRules {
		for _, name := range r.reads() {
			if !slices.ContainsFunc(ops, func(op *catalog.Op) bool { return op.Name() == name }) {
				t.Error(r.node, name)
			}
		}
	}
}
