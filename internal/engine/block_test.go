package engine

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/caiolombello/bornage/internal/report"
)

const (
	blockAll = `{"region":"us-east-1","internet_gateway_block_mode":"block-bidirectional","state":"update-complete"}`
	blockIn  = `{"region":"us-east-1","internet_gateway_block_mode":"block-ingress","state":"update-complete"}`
	blockOff = `{"region":"us-east-1","internet_gateway_block_mode":"off","state":"default-state"}`
)

func exclusion(resource, mode, state string) string {
	return fmt.Sprintf(`{"exclusion_id":"vpcbpa-exclude-1","resource_arn":"arn:aws:ec2:us-east-1:111111111111:%s","internet_gateway_exclusion_mode":"%s","state":"%s"}`, resource, mode, state)
}

// What the setting closes is left out and counted. What is not known about it
// must never hide something open.
func TestExposedBehindVPCBlock(t *testing.T) {
	const subnet, vpc, both, egress, done = "subnet/subnet-00000001", "vpc/vpc-00000001", "allow-bidirectional", "allow-egress", "create-complete"
	for name, tc := range map[string]struct {
		options, exclusions string
		open, doubt         bool
	}{
		"off":                               {blockOff, "", true, false},
		"off, with an exclusion":            {blockOff, exclusion(vpc, egress, done), true, false},
		"on":                                {blockAll, "", false, false},
		"only what comes in":                {blockIn, "", false, false},
		"subnet excluded":                   {blockAll, exclusion(subnet, both, done), true, false},
		"VPC excluded":                      {blockIn, exclusion(vpc, both, "update-complete"), true, false},
		"another VPC excluded":              {blockAll, exclusion("vpc/vpc-00000002", both, done), false, false},
		"excluded for what goes out":        {blockAll, exclusion(subnet, egress, done), false, false},
		"subnet out, VPC both":              {blockAll, exclusion(subnet, egress, done) + "," + exclusion(vpc, both, done), true, false},
		"subnet both, then out":             {blockAll, exclusion(subnet, both, done) + "," + exclusion(subnet, egress, done), true, false},
		"subnet on its way, then out":       {blockAll, exclusion(subnet, both, "create-in-progress") + "," + exclusion(subnet, egress, done), true, true},
		"exclusion deleted":                 {blockAll, exclusion(vpc, both, "delete-complete"), false, false},
		"exclusion disabled":                {blockAll, exclusion(vpc, both, "disable-complete"), false, false},
		"exclusion failed":                  {blockAll, exclusion(vpc, both, "create-failed"), false, false},
		"exclusion on its way":              {blockAll, exclusion(vpc, both, "create-in-progress"), true, true},
		"exclusion of an unknown kind":      {blockAll, exclusion(vpc, "allow-some", done), true, true},
		"exclusion without a name":          {blockAll, `{"exclusion_id":"vpcbpa-exclude-1","internet_gateway_exclusion_mode":"allow-bidirectional","state":"create-complete"}`, true, true},
		"setting on its way":                {strings.Replace(blockAll, "complete", "in-progress", 1), "", true, true},
		"unknown mode":                      {strings.Replace(blockAll, "bidirectional", "some", 1), "", true, true},
		"setting denied":                    {"!access_denied", "", true, true},
		"exclusions denied":                 {blockAll, "!access_denied", true, true},
		"exclusions stop early":             {blockAll, "+", true, true},
		"AWS does not offer it":             {"!operation_failed", "!operation_failed", true, true},
		"subnet of another account decides": {blockAll + "shared", "", true, true},
	} {
		options, shared := strings.CutSuffix(tc.options, "shared")
		row := `{"subnet_id":"subnet-00000001","vpc_id":"vpc-00000001","owner_id":"111111111111"}`
		if shared {
			row = strings.Replace(row, "111111111111", "222222222222", 1)
		}
		s := estate{
			vpcBlock: options, vpcExclusions: tc.exclusions, "ec2 describe-subnets": row,
			"ec2 describe-network-interfaces": `{"network_interface_id":"eni-00000001","subnet_id":"subnet-00000001","attached_instance_id":"i-00000001","security_group_ids":["sg-00000001"],"public_ips":["203.0.113.1"]}`,
			"ec2 describe-security-groups":    `{"group_id":"sg-00000001","group_name":"web","owner_id":"111111111111","world_open_ports":["tcp/22"]}`,
			"ec2 describe-route-tables":       `{"route_table_id":"rtb-00000001","vpc_id":"vpc-00000001","main":true,"internet_gateway_ids":["igw-00000001"]}`,
			"ec2 describe-instances":          `{"instance_id":"i-00000001","name":"box"}`,
		}
		res := exposedIn(t, s, "instance", "security_group")
		listed := slices.ContainsFunc(res.Records, func(r report.Record) bool { return r.Get("type") == "instance" })
		held := strings.Contains(res.Note, "keeps the internet out of subnet-00000001. Without it 1 more would be listed.")
		if listed != tc.open || held == tc.open || strings.Contains(res.Note, "could not be judged") != tc.doubt || len(res.NotChecked) > 0 {
			t.Errorf("%s: %v %s %v", name, res.Records, res.Note, res.NotChecked)
		}
		// The group is not unused: a public address is behind it either way.
		if slices.ContainsFunc(res.Records, func(r report.Record) bool { return r.Get("type") == "security_group" }) {
			t.Errorf("%s: %v", name, res.Records)
		}
	}
}

func TestTraceBehindVPCBlock(t *testing.T) {
	const natOut, stops, unknown = "subnet-00000002", "stops the route to the internet from ", "is not known"
	base := estate{
		"ec2 describe-subnets": `{"subnet_id":"subnet-00000001","vpc_id":"vpc-00000001"},{"subnet_id":"subnet-00000002","vpc_id":"vpc-00000001"},{"subnet_id":"subnet-00000003","vpc_id":"vpc-00000001"}`,
		"ec2 describe-route-tables": `{"route_table_id":"rtb-00000001","vpc_id":"vpc-00000001","subnet_ids":["subnet-00000001"],"default_route_target":"igw-00000001"},
			{"route_table_id":"rtb-00000002","vpc_id":"vpc-00000001","subnet_ids":["subnet-00000002"],"default_route_target":"nat-00000001"},{"route_table_id":"rtb-00000003","vpc_id":"vpc-00000001","subnet_ids":["subnet-00000003"]}`,
		"ec2 describe-internet-gateways": `{"internet_gateway_id":"igw-00000001"}`,
		"ec2 describe-nat-gateways":      `{"nat_gateway_id":"nat-00000001","state":"available","subnet_id":"subnet-00000001"}`,
	}
	for name, tc := range map[string]struct{ from, options, exclusions, note string }{
		"gateway, off":             {"subnet-00000001", blockOff, "", ""},
		"gateway, on":              {"subnet-00000001", blockAll, "", stops + "subnet-00000001"},
		"gateway, only inbound":    {"subnet-00000001", blockIn, "", stops + "subnet-00000001"},
		"gateway, outbound only":   {"subnet-00000001", blockAll, exclusion("subnet/subnet-00000001", "allow-egress", "create-complete"), stops + "subnet-00000001"},
		"NAT, on":                  {natOut, blockAll, "", stops + natOut},
		"NAT, only inbound":        {natOut, blockIn, "", ""},
		"NAT, its subnet excluded": {natOut, blockAll, exclusion("subnet/subnet-00000001", "allow-egress", "create-complete"), ""},
		"NAT, own subnet excluded": {natOut, blockAll, exclusion("subnet/subnet-00000002", "allow-bidirectional", "create-complete"), stops + natOut},
		"denied":                   {natOut, "!access_denied", "", unknown},
		"without a route":          {"subnet-00000003", "!access_denied", "", ""},
	} {
		s := estate{vpcBlock: tc.options, vpcExclusions: tc.exclusions}
		for k, v := range base {
			s[k] = v
		}
		var asked atomic.Bool
		e := setup(t, func(ctx context.Context, bin string, a ...string) ([]byte, string) {
			if slices.Contains(a, "describe-vpc-block-public-access-options") {
				asked.Store(true)
			}
			return s.run(ctx, bin, a...)
		})
		rep, err := e.Trace(t.Context(), pick(t, e, "lab-east"), Trace{ID: tc.from, Depth: 1})
		res := rep.Results[0]
		ways := slices.ContainsFunc(res.Records, func(r report.Record) bool { return r.Get("direction") == "to_internet" })
		if err != nil || rep.Failed() || (tc.note == "") != !strings.Contains(res.Note, "VPC Block") || !strings.Contains(res.Note, tc.note) || ways != (tc.from != "subnet-00000003") || asked.Load() != ways {
			t.Errorf("%s: %v %q %v", name, err, res.Note, res.Records)
		}
	}
}
