package catalog

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/jmespath/go-jmespath"
)

// The catalog is the allowlist. This test is the tripwire for widening it.
func TestCatalogIsReadOnlyAndConsistent(t *testing.T) {
	// Each read that starts with get is named here, because some of them, such
	// as get-secret-value, return data and not settings.
	command := regexp.MustCompile(`^((describe|list)-[a-z-]+|get-(public-access-block|bucket-policy-status|bucket-acl|snapshot-block-public-access-state))$`)
	action := regexp.MustCompile(`^[a-z0-9-]+:((Describe|List)[A-Za-z]+|Get(AccountPublicAccessBlock|BucketPublicAccessBlock|BucketPolicyStatus|BucketAcl|SnapshotBlockPublicAccessState))$`)
	column := regexp.MustCompile(`^[a-z][a-z0-9_]+$`)
	nodes, names := map[string]bool{}, map[string]bool{}
	for i := range Ops {
		op := &Ops[i]
		if !command.MatchString(op.Command) || !action.MatchString(op.Action) || names[op.Name()] || nodes[op.Node] {
			t.Errorf("%s: unexpected command, action or duplicate", op.Name())
		}
		names[op.Name()], nodes[op.Node] = true, true
		for _, s := range op.Steps {
			if !command.MatchString(s.Command) || !action.MatchString(s.Action) || !regexp.MustCompile(`^--[a-z-]+$`).MatchString(s.Flag) {
				t.Errorf("%s: unexpected step %s", op.Name(), s.Command)
			}
			if _, err := jmespath.Compile(s.Items); err != nil {
				t.Errorf("%s %s: %v", op.Name(), s.Command, err)
			}
		}
	}
	for i := range Ops {
		op := &Ops[i]
		seen := map[string]bool{}
		for _, f := range op.Fields {
			if !column.MatchString(f.Name) || seen[f.Name] {
				t.Errorf("%s.%s: bad or repeated name", op.Name(), f.Name)
			}
			seen[f.Name] = true
			if _, err := jmespath.Compile(f.Path); (f.Arg == "" && err != nil) || (f.Arg == "") == (f.Path == "") {
				t.Errorf("%s.%s: %v", op.Name(), f.Name, err)
			}
			if f.Ref != "" && !nodes[f.Ref] {
				t.Errorf("%s.%s: unknown reference %s", op.Name(), f.Name, f.Ref)
			}
			if f.SQL != "" && op.Table == "" {
				t.Errorf("%s.%s: SQL without a table", op.Name(), f.Name)
			}
			if regexp.MustCompile(`(?i)environ|user_?data|master|password|secret|token|description|policy`).MatchString(f.Name+strings.ReplaceAll(f.Path, "TargetHealthDescriptions", "")+f.SQL) && f.Kind != Bool && f.Name != "managed_by" { // yes or no holds no secret, and TestManagedBy covers the other
				t.Errorf("%s.%s: sensitive field", op.Name(), f.Name)
			}
		}
		if !op.Key().Default || op.Key().List || (op.Table != "" && op.Key().SQL != op.Key().Name) {
			t.Errorf("%s: unusable key", op.Name())
		}
	}
	for _, denied := range []string{"ec2 terminate-instances", "secretsmanager get-secret-value", "ec2", "", "EC2 describe-instances"} {
		if Find(denied) != nil {
			t.Errorf("%q resolved", denied)
		}
	}
}

func TestCheck(t *testing.T) {
	for _, tc := range []struct {
		field Field
		in    string
		want  string // empty means rejected
	}{
		{Field{Kind: ID, Ref: "vpc"}, `"vpc-0123456789abcdef0"`, `"vpc-0123456789abcdef0"`},
		{Field{Kind: ID, Ref: "vpc"}, `"subnet-0123456789abcdef0"`, ""},
		{Field{Kind: ID}, `"i-1"`, ""},
		{Field{Kind: ID}, `""`, `null`},
		{Field{Kind: ID, List: true}, `["sg-0000000b","sg-0000000a","sg-0000000a"]`, `["sg-0000000a","sg-0000000b"]`},
		{Field{Kind: ID, List: true}, `null`, `[]`},
		{Field{Kind: ID, List: true}, `[null]`, ""},
		{Field{Kind: ID, List: true}, `"sg-0000000a"`, ""},
		{Field{Kind: Slug}, `"a b"`, ""},
		{Field{Kind: Slug}, `7`, ""},
		{Field{Kind: Text}, `"web server 1"`, `"web server 1"`},
		{Field{Kind: Text}, `"line\nbreak"`, `"[withheld]"`},
		{Field{Kind: Text}, `"\u001b[31mred"`, `"[withheld]"`},
		{Field{Kind: Text}, `"a'; drop"`, `"[withheld]"`},
		{Field{Kind: Number}, `42`, `42`},
		{Field{Kind: Number}, `1e999`, ""},
		{Field{Kind: Number}, `"42"`, ""},
		{Field{Kind: Bool}, `false`, `false`},
		{Field{Kind: Bool}, `"false"`, ""},
		{Field{Kind: Time}, `"2026-01-02T03:04:05+02:00"`, `"2026-01-02T01:04:05Z"`},
		{Field{Kind: Time}, `"2026-01-02T03:04:05.123+0000"`, `"2026-01-02T03:04:05Z"`},
		{Field{Kind: Time}, `"yesterday"`, ""},
		{Field{Kind: CIDR}, `"10.0.0.0/16"`, `"10.0.0.0/16"`},
		{Field{Kind: CIDR}, `"10.0.0.0"`, ""},
		{Field{Kind: IP}, `"10.0.0.1"`, `"10.0.0.1"`},
		{Field{Kind: IP}, `"10.0.0.1/32"`, ""},
		{Field{Kind: Account}, `"123"`, ""},
		{Field{Kind: Domain}, `"*.example.com"`, `"*.example.com"`},
		{Field{Kind: Domain}, `"example.com; rm"`, ""},
		{Field{Kind: ELBName, List: true}, `["arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/web/50dc6c495c0c9188"]`, `["web"]`},
		{Field{Kind: ELBName, List: true}, `["arn:aws:elasticloadbalancing:us-east-1:111111111111:targetgroup/api/50dc6c495c0c9188"]`, `["api"]`},
		// A service or node group name is only unique inside its cluster.
		{Field{Kind: ARNName}, `"arn:aws:ecs:us-east-1:111111111111:service/shop/cart"`, `"shop/cart"`},
		{Field{Kind: ARNName}, `"arn:aws:ecs:us-east-1:111111111111:service/cart"`, `"cart"`},
		{Field{Kind: ARNName}, `"arn:aws:ecs:us-east-1:111111111111:cluster/shop"`, `"shop"`},
		{Field{Kind: ARNName}, `"arn:aws-cn:eks:cn-north-1:111111111111:nodegroup/platform/general/7ec7a1b2-1111-2222-3333-444455556666"`, `"platform/general"`},
		{Field{Kind: ARNName}, `"arn:aws:ecs:us-east-1:111111111111:service/shop/cart/x"`, ""},
		{Field{Kind: ARNName}, `"arn:aws:ecs:us-east-1:111111111111:task-definition/cart:7"`, ""},
		{Field{Kind: ELBName, List: true}, `["arn:aws:iam::111111111111:role/app/web/50"]`, ""},
		{Field{Kind: ID, List: true, Comma: true, Ref: "subnet"}, `"subnet-0000000b, subnet-0000000a"`, `["subnet-0000000a","subnet-0000000b"]`},
		{Field{Kind: ID, List: true, Comma: true, Ref: "subnet"}, `""`, `[]`},
		{Field{Kind: ID, List: true, Comma: true, Ref: "subnet"}, `"subnet-0000000a,sg-0000000a"`, ""},
		{Field{Kind: ARN}, `"arn:aws:iam::111111111111:instance-profile/app"`, `"arn:aws:iam::111111111111:instance-profile/app"`},
		{Field{Kind: ARN}, `"arn:aws:iam::111111111111:x y"`, ""},
	} {
		d := json.NewDecoder(strings.NewReader(tc.in))
		d.UseNumber()
		var v any
		if err := d.Decode(&v); err != nil {
			t.Fatal(err)
		}
		got, ok := tc.field.Check(v)
		data, _ := json.Marshal(got)
		if ok != (tc.want != "") || (ok && string(data) != tc.want) {
			t.Errorf("kind %d %s: got %s %v, want %q", tc.field.Kind, tc.in, data, ok, tc.want)
		}
	}
}

func TestParseRejectsMistypedFilters(t *testing.T) {
	op := Find("ec2 describe-instances")
	for field, bad := range map[string][]string{
		"instance_state": {"runing", "", "running'", "RUNNING"},
		"name":           {"a'b", `a\b`, "[withheld]"},
		"launch_time":    {"2026-01-01T00:00:00Z"},
	} {
		for _, v := range bad {
			if _, ok := op.Field(field).Parse(v); ok {
				t.Errorf("%s accepted %q", field, v)
			}
		}
	}
	if _, ok := op.Field("instance_state").Parse("running"); !ok {
		t.Error("valid state rejected")
	}
}

func TestSelect(t *testing.T) {
	op := Find("ec2 describe-instances")
	got, ok := op.Select([]string{"name"}, false)
	if !ok || len(got) != 2 || got[0].Name != "instance_id" {
		t.Fatal("key was not kept", got)
	}
	if all, _ := op.Select([]string{"*"}, false); len(all) != len(op.Fields) {
		t.Fatal(len(all))
	}
	for _, bad := range [][]string{{"nope"}, {"name", "name"}, {"*", "name"}} {
		if _, ok := op.Select(bad, false); ok {
			t.Errorf("accepted %v", bad)
		}
	}
	if _, ok := op.Select([]string{"security_group_ids"}, true); ok {
		t.Error("CLI-only field accepted in SQL")
	}
}

func TestPolicy(t *testing.T) {
	data, err := Policy([]*Op{Find("ec2 describe-volumes"), &Ops[0], &Ops[0]}, []string{"us-west-2", "us-east-1", "us-east-1"})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Version   string
		Statement []struct {
			Effect, Resource string
			Action           []string
			Condition        map[string]map[string][]string
		}
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	s := got.Statement[0]
	if got.Version != "2012-10-17" || s.Effect != "Allow" || strings.Join(s.Action, " ") != "ec2:DescribeInstances ec2:DescribeVolumes" ||
		strings.Join(s.Condition["StringEquals"]["aws:RequestedRegion"], " ") != "us-east-1 us-west-2" {
		t.Fatal(string(data))
	}
}

func TestPolicyDeniesLambdaVariables(t *testing.T) {
	deny := `"Effect": "Deny",
      "Action": [
        "kms:Decrypt"
      ],
      "Resource": "*"
    }`
	for name, want := range map[string]bool{"lambda list-functions": true, "ec2 describe-vpcs": false} {
		data, err := Policy([]*Op{Find(name)}, []string{"us-east-1"})
		if err != nil || strings.Contains(string(data), deny) != want {
			t.Errorf("%s: %s", name, data)
		}
	}
}

func TestStepArguments(t *testing.T) {
	arn, name := &Step{ARN: true}, &Step{}
	for v, want := range map[any]bool{"arn:aws:ecs:us-east-1:111111111111:cluster/shop": true, "shop": false, "--endpoint-url": false, "arn:aws:ecs:us-east-1:111111111111:cluster/a b": false, nil: false, 7: false} {
		if _, ok := arn.Argument(v); ok != want {
			t.Errorf("ARN %v: %v", v, ok)
		}
	}
	for v, want := range map[any]bool{"platform": true, "-platform": false, "--profile": false, "": false, "a b": false, "file://x": false, "@x": false, nil: false} {
		if _, ok := name.Argument(v); ok != want {
			t.Errorf("name %v: %v", v, ok)
		}
	}
}

func TestPolicyCoversEveryStep(t *testing.T) {
	data, err := Policy([]*Op{Find("ecs describe-services")}, nil)
	for _, action := range []string{"ecs:DescribeServices", "ecs:ListClusters", "ecs:ListServices"} {
		if err != nil || !strings.Contains(string(data), action) {
			t.Error(action, "missing", err)
		}
	}
}

// AWS puts an account ID in RequesterId and names the owner only in the
// description. The text itself must never come out.
func TestManagedBy(t *testing.T) {
	var path string
	op := Find("ec2 describe-network-interfaces")
	for _, f := range op.Fields {
		if f.Name == "managed_by" {
			path = f.Path
		}
	}
	for face, want := range map[string]any{
		`{"RequesterManaged":true,"RequesterId":"222222222222","Description":"ELB net/hunter2/1"}`:   "amazon-elb",
		`{"RequesterManaged":true,"RequesterId":"222222222222","Description":"RDSNetworkInterface"}`: "amazon-rds",
		`{"RequesterManaged":true,"RequesterId":"amazon-elasticache","Description":"hunter2"}`:       "amazon-elasticache",
		`{"RequesterManaged":true,"RequesterId":"222222222222","Description":"hunter2"}`:             nil,
		`{"RequesterManaged":true,"RequesterId":"222222222222"}`:                                     nil,
		`{"RequesterManaged":false,"Description":"ELB net/mine/1"}`:                                  nil,
		`{"Description":"RDSNetworkInterface"}`:                                                      nil,
	} {
		var v any
		if err := json.Unmarshal([]byte(face), &v); err != nil {
			t.Fatal(err)
		}
		if got, err := jmespath.Search(path, v); err != nil || got != want {
			t.Errorf("%s: got %v %v, want %v", face, got, err, want)
		}
	}
}
