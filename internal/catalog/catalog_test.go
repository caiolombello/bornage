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
	command := regexp.MustCompile(`^(describe|list)-[a-z-]+$`)
	action := regexp.MustCompile(`^[a-z0-9]+:(Describe|List)[A-Za-z]+$`)
	column := regexp.MustCompile(`^[a-z_]+$`)
	nodes, names := map[string]bool{}, map[string]bool{}
	for i := range Ops {
		op := &Ops[i]
		if !command.MatchString(op.Command) || !action.MatchString(op.Action) || names[op.Name()] || nodes[op.Node] {
			t.Errorf("%s: unexpected command, action or duplicate", op.Name())
		}
		names[op.Name()], nodes[op.Node] = true, true
	}
	for i := range Ops {
		op := &Ops[i]
		seen := map[string]bool{}
		for _, f := range op.Fields {
			if !column.MatchString(f.Name) || seen[f.Name] {
				t.Errorf("%s.%s: bad or repeated name", op.Name(), f.Name)
			}
			seen[f.Name] = true
			if _, err := jmespath.Compile(f.Path); err != nil {
				t.Errorf("%s.%s: %v", op.Name(), f.Name, err)
			}
			if f.Ref != "" && !nodes[f.Ref] {
				t.Errorf("%s.%s: unknown reference %s", op.Name(), f.Name, f.Ref)
			}
			if f.SQL != "" && op.Table == "" {
				t.Errorf("%s.%s: SQL without a table", op.Name(), f.Name)
			}
			if regexp.MustCompile(`(?i)environ|user_?data|master|password|secret|token|description|policy`).MatchString(f.Name + f.Path + f.SQL) {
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
	data, err := Policy([]*Op{&Ops[1], &Ops[0], &Ops[0]}, []string{"us-west-2", "us-east-1", "us-east-1"})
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
