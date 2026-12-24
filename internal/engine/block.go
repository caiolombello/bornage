package engine

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/report"
)

// An account can stop the internet gateways of all its VPCs in a Region with
// one setting, VPC Block Public Access, and make exclusions from it.
const (
	vpcBlock      = "ec2 describe-vpc-block-public-access-options"
	vpcExclusions = "ec2 describe-vpc-block-public-access-exclusions"
)

var vpcBlocks = []string{vpcBlock, vpcExclusions}

// gate says what may pass between a subnet and an internet gateway. The zero
// value is not known, and then nothing that a route opens may be left out.
type gate int

const (
	gateUnknown gate = iota
	gateOpen
	gateOutbound // only what a NAT or egress-only gateway starts
	gateShut
)

// blockade is that setting with its exclusions.
type blockade struct {
	account    string
	mode       string            // off, block-bidirectional, block-ingress, or empty when not known
	exclusions map[string][]gate // all of a subnet or VPC, in no order that counts
}

// newBlockade reads the setting out of complete answers. Everything that is
// still changing counts as not known.
func newBlockade(account string, options, exclusions []report.Record, complete bool) *blockade {
	b := &blockade{account: account, exclusions: map[string][]gate{}}
	nameless := func(r report.Record) bool { return r.Get("resource_arn") == nil } // it may be for any subnet
	if !complete || len(options) != 1 || slices.ContainsFunc(exclusions, nameless) {
		return b
	}
	mode, _ := options[0].Get("internet_gateway_block_mode").(string)
	if state := options[0].Get("state"); !slices.Contains([]string{"off", "block-bidirectional", "block-ingress"}, mode) || (state != "default-state" && state != "update-complete") {
		return b
	}
	b.mode = mode
	for _, row := range exclusions {
		arn, _ := row.Get("resource_arn").(string)
		id := arn[strings.LastIndex(arn, "/")+1:]
		allows := gateUnknown
		switch row.Get("state") {
		case "create-failed", "delete-complete", "disable-complete":
			continue // not in effect
		case "create-complete", "update-complete":
			switch row.Get("internet_gateway_exclusion_mode") {
			case "allow-bidirectional":
				allows = gateOpen
			case "allow-egress":
				allows = gateOutbound
			}
		}
		b.exclusions[id] = append(b.exclusions[id], allows)
	}
	return b
}

// at judges one subnet, given its row. An exclusion of the VPC counts for all
// its subnets.
func (b *blockade) at(subnet report.Record) gate {
	id, _ := subnet.Get("subnet_id").(string)
	vpc, _ := subnet.Get("vpc_id").(string)
	// In a shared subnet the setting of the account that owns it decides.
	if owner, known := subnet.Get("owner_id").(string); b.mode == "" || id == "" || (known && b.account != "" && owner != b.account) {
		return gateUnknown
	}
	if b.mode == "off" {
		return gateOpen
	}
	allowed := slices.Concat(b.exclusions[id], b.exclusions[vpc])
	switch {
	case slices.Contains(allowed, gateOpen):
		return gateOpen
	case slices.Contains(allowed, gateUnknown):
		return gateUnknown
	case b.mode == "block-ingress" || slices.Contains(allowed, gateOutbound):
		return gateOutbound
	}
	return gateShut
}

// blockade asks the target for the setting.
func (e *Engine) blockade(ctx context.Context, t config.Target) *blockade {
	reads := make([]read, len(vpcBlocks))
	for i, name := range vpcBlocks {
		reads[i] = read{op: catalog.Find(name), fields: allFields(catalog.Find(name))}
	}
	rows, sources := e.readEach(ctx, t, reads)
	return newBlockade(t.Account, rows[0], rows[1], !slices.ContainsFunc(sources, func(s report.Source) bool { return s.Error != nil || s.Truncated }))
}

// blocked tells what the setting does to the routes that toInternet found. The
// route is there either way, so the steps stay in the answer.
func (g *graph) blocked(start node, b *blockade) string {
	var shut []string
	unknown := false
	for _, way := range g.ways(start) {
		row, needs := g.row(way.subnet), gateOpen
		switch way.exit.kind {
		case "nat_gateway": // it leaves through the subnet that the gateway is in
			id, _ := g.row(way.exit).Get("subnet_id").(string)
			row, needs = g.row(node{"subnet", id}), gateOutbound
		case "internet_gateway":
		default:
			continue
		}
		switch at := b.at(row); {
		case at == gateUnknown:
			unknown = true
		case at > needs:
			shut = add(shut, way.subnet.id)
		}
	}
	var notes []string
	if len(shut) > 0 {
		notes = append(notes, fmt.Sprintf("VPC Block Public Access is on (%s) and stops the route to the internet from %s.", b.mode, some(shut)))
	}
	if unknown {
		notes = append(notes, "Whether VPC Block Public Access stops the route to the internet is not known.")
	}
	return strings.Join(notes, " ")
}
