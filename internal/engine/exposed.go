package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/report"
)

// exposedRule says how to find the resources of one type that are open to
// everyone. Here the dangerous mistake is silence, because a type without
// records reads as safe. So a rule also says when it could not see everything.
type exposedRule struct {
	node string
	// needs lists the reads that find depends on. When one of them returned
	// nothing usable, the type is not judged.
	needs []string
	helps []string // reads that only add detail
	later []string // reads that depend on the answers to the first ones
	// whole marks a claim about absence, which a list that stopped early
	// cannot support.
	whole bool
	// gated marks what VPC Block Public Access can keep closed. find must not
	// read anything then, because it runs once more without that setting.
	gated bool
	// find returns the records, and whether it could judge all it saw.
	find func(*exposure) ([]report.Record, bool)
}

var (
	network = []string{"ec2 describe-network-interfaces", "ec2 describe-security-groups", "ec2 describe-subnets", "ec2 describe-route-tables"}
	owners  = []string{"ec2 describe-instances", "elbv2 describe-load-balancers", "rds describe-db-instances", "elb describe-load-balancers"}
)

const (
	accountBlock = "s3control get-public-access-block"
	bucketBlock  = "s3api get-public-access-block"
	bucketPolicy = "s3api get-bucket-policy-status"
	bucketACL    = "s3api get-bucket-acl"
	targetHealth = "elbv2 describe-target-health"
	functionList = "lambda list-functions"
	classicList  = "elb describe-load-balancers"
)

// Data that anyone can copy comes first, then what the network lets in.
var exposedRules = []exposedRule{
	{node: "bucket", needs: []string{"s3api list-buckets", accountBlock}, later: []string{bucketBlock, bucketPolicy, bucketACL}, find: (*exposure).buckets},
	{node: "snapshot", needs: []string{"ec2 describe-snapshots", "ec2 get-snapshot-block-public-access-state"}, find: (*exposure).snapshots},
	{node: "image", needs: []string{"ec2 describe-images"}, find: shared("image", "public")},
	{node: "db_snapshot", needs: []string{"rds describe-db-snapshot-attributes"}, find: shared("db_snapshot", "is_public")},
	{node: "db_cluster_snapshot", needs: []string{"rds describe-db-cluster-snapshot-attributes"}, find: shared("db_cluster_snapshot", "is_public")},
	{node: "db_instance", needs: append([]string{"rds describe-db-instances"}, network[1:]...), helps: vpcBlocks, gated: true, find: (*exposure).databases},
	{node: "instance", needs: network, helps: append([]string{owners[0], roleDetails}, vpcBlocks...), gated: true, find: func(x *exposure) ([]report.Record, bool) { return x.interfaces("instance") }},
	{node: "network_interface", needs: network, helps: append(owners[1:], vpcBlocks...), gated: true, find: func(x *exposure) ([]report.Record, bool) { return x.interfaces("network_interface") }},
	{node: "load_balancer", needs: append([]string{"elbv2 describe-load-balancers", "elbv2 describe-listeners"}, network[1:]...), helps: vpcBlocks, gated: true, find: (*exposure).loadBalancers},
	{node: "classic_load_balancer", needs: append([]string{classicList}, network[1:]...), helps: vpcBlocks, gated: true, find: (*exposure).classicBalancers},
	{node: "load_balancer_target", needs: append([]string{classicList, "elbv2 describe-target-groups", "elbv2 describe-load-balancers", "elbv2 describe-listeners"}, network[1:]...),
		helps: append([]string{network[0], owners[0], functionList, roleDetails}, vpcBlocks...), later: []string{targetHealth}, find: (*exposure).targets},
	{node: "function", needs: []string{"lambda list-function-url-configs"}, helps: []string{functionList, roleDetails}, find: (*exposure).functions},
	{node: "eks_cluster", needs: []string{"eks describe-cluster"}, find: (*exposure).clusters},
	{node: "resource_policy", needs: []string{"accessanalyzer list-analyzers", "accessanalyzer list-findings"}, find: (*exposure).policies},
	{node: "security_group", needs: network, whole: true, find: (*exposure).openGroups},
}

const (
	exposedNote  = "Open by configuration, which can be intended. bornage does not check network ACLs, firewalls, object permissions, CloudFront or API Gateway."
	analyzerNote = " resource_policy needs an IAM Access Analyzer for external access in this account and Region. AWS does not charge for it."
)

// ExposedTypes returns the resource types exposed can judge.
func ExposedTypes() []string {
	var kinds []string
	for _, r := range exposedRules {
		kinds = append(kinds, r.node)
	}
	return kinds
}

func (r exposedRule) reads() []string { return slices.Concat(r.needs, r.helps, r.later) }

// ExposedOperations returns what exposed reads, for policy generation.
func ExposedOperations() []*catalog.Op {
	return append(named(exposedRules, exposedRule.reads), catalog.Find(podIdentity)) // for a linked cluster
}

func named[R any](rules []R, names func(R) []string) []*catalog.Op {
	var ops []*catalog.Op
	for i := range catalog.Ops {
		op := &catalog.Ops[i]
		if slices.ContainsFunc(rules, func(r R) bool { return slices.Contains(names(r), op.Name()) }) {
			ops = append(ops, op)
		}
	}
	return ops
}

// Exposed lists what is open to everyone on the internet, or to every AWS
// account.
func (e *Engine) Exposed(ctx context.Context, targets []config.Target, types []string) (report.Report, error) {
	return e.survey(ctx, "exposed", targets, types, ExposedTypes(), func(ctx context.Context, t config.Target) report.Result {
		res, found := e.exposed(ctx, t, types)
		digest(&res, found, types, "type")
		return res
	})
}

// exposed returns the result without records, and every record found.
func (e *Engine) exposed(ctx context.Context, t config.Target, types []string) (report.Result, []report.Record) {
	var rules []exposedRule
	for _, r := range exposedRules {
		if len(types) == 0 || slices.Contains(types, r.node) {
			rules = append(rules, r)
		}
	}
	res := report.Result{Scope: scope(t), Note: exposedNote}
	if code := e.attest(ctx, t); code != "" {
		return report.Result{Scope: scope(t), Error: problem(code)}, nil
	}
	x := &exposure{account: t.Account, lists: &lists{}, sources: map[string]report.Source{}, index: map[node]report.Record{}}
	x.read = func(reads []read) ([][]report.Record, []report.Source) { return e.readEach(ctx, t, reads) }
	first := named(rules, func(r exposedRule) []string { return slices.Concat(r.needs, r.helps) })
	rows := x.load(first, nil)
	x.g = newGraph(first, rows, x.order)
	for kind, rows := range x.g.rows {
		for _, row := range rows {
			x.index[node{kind, row[0].Value.(string)}] = row
		}
	}
	x.readAccess()
	x.judge(rules, &res)
	res.Note += x.blockNote()
	if x.noAnalyzer {
		res.Note += analyzerNote
	}
	for i, r := range x.found {
		x.found[i] = x.withRole(r)
	}
	if slices.ContainsFunc(x.found, func(r report.Record) bool { return r.Get("role") != nil }) {
		res.Note += accessNote
	}
	x.g.reads = x.order
	x.g.account(&res)
	return res, x.found
}

// judge runs the rules, and says which types it could not judge completely.
func (x *exposure) judge(rules []exposedRule, res *report.Result) {
	for _, r := range rules {
		usable, complete := true, true
		for _, name := range r.needs {
			s := x.sources[name]
			usable = usable && (s.Error == nil || s.Observed > 0)
			complete = complete && s.Error == nil && !s.Truncated
		}
		if usable && (complete || !r.whole) {
			records, all := r.find(x)
			if r.gated && len(x.shut) > 0 {
				x.bare = true
				without, _ := r.find(x)
				x.bare, x.held = false, x.held+len(without)-len(records)
			}
			x.found = append(x.found, records...)
			complete = complete && all
		}
		if !complete {
			res.NotChecked = append(res.NotChecked, r.node)
		}
	}
}

// exposure is what one run knows about one target.
type exposure struct {
	account    string
	g          *graph
	index      map[node]report.Record
	read       func([]read) ([][]report.Record, []report.Source)
	lists      *lists
	sources    map[string]report.Source // by operation
	order      []report.Source          // the same, in the order they were read
	found      []report.Record
	noAnalyzer bool
	access     map[string]string // by role
	k          *kubeState        // the cluster, when it is about one

	block      *blockade // VPC Block Public Access
	bare       bool      // judge as if that setting was off
	shut       []string  // subnets that it keeps closed
	held       int       // what it keeps out of the records
	blockDoubt bool      // it may keep more closed, but that is not known
}

const (
	fullAccess  = "full"
	fullBounded = "full_within_boundary"
	notFull     = "not_full"
	accessNote  = " role_access is full when a policy of the role allows every action on every resource. not_full can still be a lot, and empty means not known."
)

func (x *exposure) readAccess() {
	x.access = map[string]string{}
	for _, row := range x.g.rows["role"] {
		access := notFull
		if row.Get("full_access_inline") == true || len(texts(row.Get("full_access_policies"))) > 0 {
			access = fullAccess
			if row.Get("permissions_boundary") == true {
				access = fullBounded
			}
		}
		x.access[row[0].Value.(string)] = access
	}
}

// withRole adds which role someone gets who takes over the resource.
func (x *exposure) withRole(r report.Record) report.Record {
	id, kinds := r.Get("id").(string), []string{r.Get("type").(string)}
	if kinds[0] == "load_balancer_target" {
		kinds = []string{"instance", "function"}
	}
	for _, kind := range kinds {
		if kind == "function" {
			name, _ := (&catalog.Field{Kind: catalog.ARNName}).Check(id)
			id = fmt.Sprint(name)
		}
		if kind != "instance" && kind != "function" {
			continue
		}
		for _, ed := range x.g.out[node{kind, id}] {
			if ed.to.kind == "role" {
				return held(r, ed.to.id, x.access[ed.to.id])
			}
		}
	}
	return r
}

// held fills in the role and what it may do. Empty means not known.
func held(r report.Record, role, access string) report.Record {
	for i := range r {
		if r[i].Name == "role" && role != "" {
			r[i].Value = role
		}
		if r[i].Name == "role_access" && access != "" {
			r[i].Value = access
		}
	}
	return r
}

func (x *exposure) load(ops []*catalog.Op, only func(op, value string) bool) [][]report.Record {
	reads := make([]read, len(ops))
	for i, op := range ops {
		// A bucket or function that denies one call must not hide the others.
		reads[i] = read{op: op, fields: allFields(op), lists: x.lists, public: true, partial: op.OnRequest}
		if only != nil {
			reads[i].only = func(value string) bool { return only(op.Name(), value) }
		}
	}
	rows, sources := x.read(reads)
	for _, s := range sources {
		x.sources[s.Operation] = s
	}
	x.order = append(x.order, sources...)
	return rows
}

func (x *exposure) complete(operation string) bool {
	s := x.sources[operation]
	return s.Error == nil && !s.Truncated
}

func open(kind string, row report.Record, name any, why string) report.Record {
	return reachable(kind, row[0].Value.(string), name, why, reach{})
}

func reachable(kind, id string, name any, why string, r reach) report.Record {
	list := func(v []string) any {
		if len(v) == 0 {
			return nil
		}
		return v
	}
	return report.Record{{Name: "type", Value: kind}, {Name: "id", Value: id}, {Name: "name", Value: name}, {Name: "why", Value: why},
		{Name: "ports", Value: list(r.ports)}, {Name: "public_ips", Value: list(r.addresses)}, {Name: "security_group_ids", Value: list(r.groups)},
		{Name: "role", Value: nil}, {Name: "role_access", Value: nil}}
}

// shared lists the rows that a flag marks as shared with everyone.
func shared(kind, flag string) func(*exposure) ([]report.Record, bool) {
	return func(x *exposure) (records []report.Record, _ bool) {
		for _, row := range x.g.rows[kind] {
			if row.Get(flag) == true {
				records = append(records, open(kind, row, row.Get("name"), "shared with every AWS account"))
			}
		}
		return records, true
	}
}

// snapshots gets a list that AWS already limited to what everyone may restore.
// The setting of the account can still make those private.
func (x *exposure) snapshots() (records []report.Record, _ bool) {
	for _, row := range x.g.rows["snapshot_sharing"] {
		if row.Get("state") == "block-all-sharing" {
			return nil, true
		}
	}
	for _, row := range x.g.rows["snapshot"] {
		records = append(records, open("snapshot", row, row.Get("name"), "shared with every AWS account"))
	}
	return records, true
}

// buckets follows how S3 decides: the stricter of the account and the bucket
// settings wins, and only what they leave open is worth a call.
func (x *exposure) buckets() (records []report.Record, _ bool) {
	if len(x.g.rows["account_access_block"]) != 1 {
		return nil, false
	}
	account := x.g.rows["account_access_block"][0]
	ignores, restricts := account.Get("ignore_public_acls") == true, account.Get("restrict_public_buckets") == true
	if (ignores && restricts) || len(x.g.rows["bucket"]) == 0 {
		return nil, true
	}
	of := func(rows []report.Record) map[string]report.Record {
		out := map[string]report.Record{}
		for _, row := range rows {
			out[row[0].Value.(string)] = row
		}
		return out
	}
	blocks := of(x.load([]*catalog.Op{catalog.Find(bucketBlock)}, nil)[0])
	rows := x.load([]*catalog.Op{catalog.Find(bucketPolicy), catalog.Find(bucketACL)}, func(op, bucket string) bool {
		block, known := blocks[bucket]
		if op == bucketPolicy {
			return known && !restricts && block.Get("restrict_public_buckets") != true
		}
		return known && !ignores && block.Get("ignore_public_acls") != true
	})
	policies, acls := of(rows[0]), of(rows[1])
	for _, row := range x.g.rows["bucket"] {
		name := row[0].Value.(string)
		var why []string
		if policies[name].Get("is_public") == true {
			why = append(why, "bucket policy")
		}
		if len(texts(acls[name].Get("everyone_permissions"))) > 0 {
			why = append(why, "access list for everyone")
		}
		if len(texts(acls[name].Get("any_aws_account_permissions"))) > 0 {
			why = append(why, "access list for any AWS account")
		}
		if len(why) > 0 {
			records = append(records, open("bucket", row, nil, "public through "+strings.Join(why, " and ")))
		}
	}
	return records, x.complete(bucketBlock) && x.complete(bucketPolicy) && x.complete(bucketACL)
}

func (x *exposure) functions() (records []report.Record, _ bool) {
	for _, row := range x.g.rows["function_url"] {
		if row.Get("auth_type") == "NONE" {
			records = append(records, open("function", row, nil, "function URL with auth type NONE"))
		}
	}
	return records, true
}

func (x *exposure) clusters() (records []report.Record, _ bool) {
	for _, row := range x.g.rows["eks_cluster"] {
		if row.Get("endpoint_open_to_world") == true {
			records = append(records, open("eks_cluster", row, nil, "API endpoint accepts every address"))
		}
	}
	return records, true
}

// policies passes on what IAM Access Analyzer found, which covers queues,
// topics, keys, secrets, repositories and more. AWS evaluates the policies,
// bornage does not read them.
func (x *exposure) policies() (records []report.Record, _ bool) {
	x.noAnalyzer = !slices.ContainsFunc(x.g.rows["analyzer"], func(row report.Record) bool {
		return row.Get("type") == "ACCOUNT" && row.Get("status") == "ACTIVE"
	})
	seen := map[string]bool{}
	for _, row := range x.g.rows["access_finding"] {
		arn, _ := row.Get("resource").(string)
		if row.Get("is_public") != true || seen[arn] || slices.ContainsFunc(x.found, func(r report.Record) bool { return ends(arn, r.Get("id").(string)) }) {
			continue
		}
		seen[arn] = true
		records = append(records, reachable("resource_policy", arn, row.Get("resource_type"), "IAM Access Analyzer reports public access", reach{}))
	}
	return records, !x.noAnalyzer
}

func ends(arn, id string) bool {
	return arn == id || strings.HasSuffix(arn, ":"+id) || strings.HasSuffix(arn, "/"+id)
}

// reach is what the network settings let in from every address.
type reach struct {
	ports, addresses, groups []string
	unknown                  bool // a security group or route table was not visible
}

func add(list []string, more ...string) []string {
	list = append(list, more...)
	slices.Sort(list)
	return slices.Compact(list)
}

// passes tells whether the account lets traffic from the internet into a
// subnet. What is not known passes, so that nothing open is left out.
func (x *exposure) passes(subnet string) bool {
	if x.bare {
		return true
	}
	if x.block == nil {
		x.block = newBlockade(x.account, x.g.rows["vpc_access_block"], x.g.rows["vpc_access_exclusion"], x.complete(vpcBlock) && x.complete(vpcExclusions))
	}
	switch x.block.at(x.index[node{"subnet", subnet}]) {
	case gateOpen:
		return true
	case gateUnknown:
		x.blockDoubt = true
		return true
	}
	x.shut = add(x.shut, subnet)
	return false
}

func (x *exposure) blockNote() (note string) {
	if len(x.shut) > 0 {
		note = fmt.Sprintf(" VPC Block Public Access is on (%s) and keeps the internet out of %s.", x.block.mode, some(x.shut))
		if x.held > 0 {
			note += fmt.Sprintf(" Without it %d more would be listed.", x.held)
		}
	}
	if x.blockDoubt {
		note += " VPC Block Public Access could not be judged for everything, so some of what is listed may be closed by it."
	}
	return note
}

// routed tells whether a subnet has a route from an internet gateway that is
// not blocked, for each IP version. known is false when its route table was
// not visible.
func (x *exposure) routed(subnet string) (v4, v6, known bool) {
	for _, ed := range x.g.in[node{"subnet", subnet}] {
		if table := x.index[ed.from]; ed.from.kind == "route_table" && table != nil {
			known = true
			v4 = v4 || len(texts(table.Get("internet_gateway_ids"))) > 0
			v6 = v6 || len(texts(table.Get("ipv6_internet_gateway_ids"))) > 0
		}
	}
	if (v4 || v6) && !x.passes(subnet) {
		return false, false, known
	}
	return v4, v6, known
}

// opened returns the ports that any of the groups opens, and which groups.
func (x *exposure) opened(groups []string, v4, v6 bool) (r reach) {
	for _, id := range groups {
		row := x.index[node{"security_group", id}]
		if row == nil {
			r.unknown = true
			continue
		}
		var ports []string
		if v4 {
			ports = append(ports, texts(row.Get("world_open_ports"))...)
		}
		if v6 {
			ports = append(ports, texts(row.Get("world_open_ports_ipv6"))...)
		}
		if len(ports) > 0 {
			r.ports, r.groups = add(r.ports, ports...), add(r.groups, id)
		}
	}
	return r
}

func (x *exposure) face(row report.Record) reach {
	v4, v6 := texts(row.Get("public_ips")), texts(row.Get("ipv6_addresses"))
	subnet, _ := row.Get("subnet_id").(string)
	if len(v4)+len(v6) == 0 || subnet == "" {
		return reach{}
	}
	route4, route6, known := x.routed(subnet)
	if !known {
		return reach{unknown: true}
	}
	if !route4 {
		v4 = nil
	}
	if !route6 {
		v6 = nil
	}
	r := x.opened(texts(row.Get("security_group_ids")), len(v4) > 0, len(v6) > 0)
	if len(r.ports) > 0 {
		r.addresses = add(nil, slices.Concat(v4, v6)...)
	}
	return r
}

// interfaces covers whatever has a public address in the VPC: instances, and
// under network_interface the rest, such as Fargate tasks. Load balancers and
// databases have their own rules, which know the port they listen on.
func (x *exposure) interfaces(kind string) (records []report.Record, all bool) {
	all = true
	instances := map[string]reach{}
	var order []string
	for _, row := range x.g.rows["network_interface"] {
		id, attached := row.Get("attached_instance_id").(string)
		if attached != (kind == "instance") || (!attached && x.managed(row)) {
			continue
		}
		r := x.face(row)
		all = all && !r.unknown
		if len(r.ports) == 0 {
			continue
		}
		if !attached {
			records = append(records, reachable(kind, row[0].Value.(string), row.Get("managed_by"), "public address, route and open security group", r))
			continue
		}
		had, seen := instances[id]
		if !seen {
			order = append(order, id)
		}
		instances[id] = reach{ports: add(had.ports, r.ports...), addresses: add(had.addresses, r.addresses...), groups: add(had.groups, r.groups...)}
	}
	slices.Sort(order)
	for _, id := range order {
		records = append(records, reachable(kind, id, x.index[node{"instance", id}].Get("name"), "public address, route and open security group", instances[id]))
	}
	return records, all
}

// managed tells whether an interface belongs to a load balancer or database
// that another rule judges. AWS does not name the owner, so it is matched by
// subnet and security groups. Without a match it is listed as an interface.
func (x *exposure) managed(face report.Record) bool {
	var rows []report.Record
	switch face.Get("managed_by") {
	case "amazon-elb":
		rows = slices.Concat(x.g.rows["load_balancer"], x.g.rows["classic_load_balancer"])
	case "amazon-rds":
		rows = x.g.rows["db_instance"]
	}
	subnet, _ := face.Get("subnet_id").(string)
	return slices.ContainsFunc(rows, func(row report.Record) bool {
		return slices.Contains(texts(row.Get("subnet_ids")), subnet) && slices.Equal(texts(row.Get("security_group_ids")), texts(face.Get("security_group_ids")))
	})
}

func (x *exposure) anyRouted(row report.Record) (v4, v6, known bool) {
	known = true
	for _, subnet := range texts(row.Get("subnet_ids")) {
		a, b, k := x.routed(subnet)
		v4, v6, known = v4 || a, v6 || b, known && k
	}
	return v4, v6, known
}

func (x *exposure) databases() (records []report.Record, all bool) {
	all = true
	for _, row := range x.g.rows["db_instance"] {
		if row.Get("publicly_accessible") != true {
			continue
		}
		v4, _, known := x.anyRouted(row)
		r := x.opened(texts(row.Get("security_group_ids")), v4, false)
		all = all && known && !r.unknown
		if port, ok := number(row.Get("port")); ok { // none while it is being created
			if !slices.ContainsFunc(r.ports, func(p string) bool { return covers(p, "tcp", port) }) {
				continue
			}
			r.ports = []string{"tcp/" + strconv.Itoa(port)}
		}
		if len(r.ports) > 0 {
			records = append(records, reachable("db_instance", row[0].Value.(string), nil, "publicly accessible, route and open security group", r))
		}
	}
	return records, all
}

func (x *exposure) loadBalancers() (records []report.Record, all bool) {
	all = true
	listeners := map[string][]report.Record{}
	for _, row := range x.g.rows["listener"] {
		name, _ := row.Get("load_balancer_name").(string)
		listeners[name] = append(listeners[name], row)
	}
	for _, row := range x.g.rows["load_balancer"] {
		if row.Get("scheme") != "internet-facing" {
			continue
		}
		v4, v6, known := x.anyRouted(row)
		groups := texts(row.Get("security_group_ids"))
		r := x.opened(groups, v4, v6)
		all = all && known && !r.unknown
		if len(groups) == 0 && (v4 || v6) { // a network load balancer without groups lets everything in
			r.ports = []string{"all"}
		}
		var ports []string
		id := row[0].Value.(string)
		for _, l := range listeners[id] {
			port, ok := number(l.Get("port"))
			for _, protocol := range transport(l.Get("protocol")) {
				if ok && slices.ContainsFunc(r.ports, func(p string) bool { return covers(p, protocol, port) }) {
					ports = add(ports, protocol+"/"+strconv.Itoa(port))
				}
			}
		}
		if r.ports = ports; len(ports) > 0 {
			records = append(records, reachable("load_balancer", id, nil, "internet-facing with an open listener", r))
		}
	}
	return records, all
}

func (x *exposure) classicBalancers() (records []report.Record, all bool) {
	all = true
	for _, row := range x.g.rows["classic_load_balancer"] {
		if row.Get("scheme") != "internet-facing" {
			continue
		}
		v4, _, known := x.anyRouted(row) // it has no IPv6 address inside a VPC
		r := x.opened(texts(row.Get("security_group_ids")), v4, false)
		all = all && known && !r.unknown
		var ports []string
		for _, listener := range texts(row.Get("ports")) {
			port, err := strconv.Atoi(strings.TrimPrefix(listener, "tcp/"))
			if err == nil && slices.ContainsFunc(r.ports, func(p string) bool { return covers(p, "tcp", port) }) {
				ports = append(ports, listener)
			}
		}
		if r.ports = ports; len(ports) > 0 {
			records = append(records, reachable("classic_load_balancer", row[0].Value.(string), nil, "internet-facing with an open listener", r))
		}
	}
	return records, all
}

// targets lists what an open load balancer forwards to. An application load
// balancer can itself be the target of a network load balancer, so what it
// forwards to counts as well. Rules and health do not matter: a target group
// names every load balancer that uses it.
func (x *exposure) targets() (records []report.Record, all bool) {
	front, all := x.loadBalancers()
	type target struct{ kind, id string }
	open, asked := map[string]bool{}, map[string]bool{}
	for _, r := range front {
		open[r.Get("id").(string)] = true
	}
	found, order := map[target]reach{}, []target{}
	classic, known := x.classicBalancers()
	all = all && known
	for _, r := range classic {
		name := r.Get("id").(string)
		for _, id := range texts(x.index[node{"classic_load_balancer", name}].Get("instance_ids")) {
			to := target{"instance", id}
			if _, seen := found[to]; !seen {
				order = append(order, to)
			}
			found[to] = reach{groups: add(found[to].groups, name)}
		}
	}
	for {
		fronts := map[string][]string{} // target group to its open load balancers
		for _, group := range x.g.rows["target_group"] {
			name := group[0].Value.(string)
			for _, lb := range texts(group.Get("load_balancer_names")) {
				if open[lb] && !asked[name] {
					fronts[name] = add(fronts[name], lb)
				}
			}
		}
		if len(fronts) == 0 {
			break
		}
		rows := x.load([]*catalog.Op{catalog.Find(targetHealth)}, func(_, arn string) bool {
			name, _ := catalog.Find(targetHealth).Key().Check(arn)
			return len(fronts[fmt.Sprint(name)]) > 0
		})[0]
		all = all && x.complete(targetHealth)
		for name := range fronts {
			asked[name] = true
		}
		for _, row := range rows {
			name := row[0].Value.(string)
			group := x.index[node{"target_group", name}]
			for field, kind := range map[string]string{"instance_ids": "instance", "ip_addresses": "address", "function_names": "function", "load_balancer_names": "load_balancer"} {
				for _, id := range texts(row.Get(field)) {
					if kind == "load_balancer" {
						open[id] = true
					}
					to := target{kind, id}
					if kind == "address" { // the same address can exist in several VPCs
						vpc, _ := group.Get("vpc_id").(string)
						to.kind = "address in " + vpc
					}
					r, seen := found[to]
					if !seen {
						order = append(order, to)
					}
					r.groups = add(r.groups, fronts[name]...)
					if ports := texts(row.Get("ports")); len(ports) == 1 { // with several, AWS does not say here which is whose
						for _, protocol := range transport(group.Get("protocol")) {
							r.ports = add(r.ports, protocol+"/"+ports[0])
						}
					}
					found[to] = r
				}
			}
		}
	}
	slices.SortFunc(order, func(a, b target) int { return cmp.Or(strings.Compare(a.id, b.id), strings.Compare(a.kind, b.kind)) })
	for _, to := range order {
		r := found[to]
		id, name := to.id, any(nil)
		if to.kind == "instance" {
			name = x.index[node{"instance", id}].Get("name")
		} else if vpc, ok := strings.CutPrefix(to.kind, "address in "); ok {
			if face := x.g.faces[address{vpc, id}]; face != "" {
				id, name = face, id
			}
		}
		records = append(records, reachable("load_balancer_target", id, name, "behind open load balancer "+strings.Join(r.groups, ", "), reach{ports: r.ports}))
	}
	return records, all
}

// openGroups lists the rules that would expose whatever comes behind them.
func (x *exposure) openGroups() (records []report.Record, _ bool) {
	behind := map[string]bool{}
	x.bare = true // a blocked public address is still one
	defer func() { x.bare = false }()
	for _, row := range x.g.rows["network_interface"] {
		r := x.face(row)
		if r.unknown {
			return nil, false
		}
		for _, id := range r.groups {
			behind[id] = true
		}
	}
	for _, row := range x.g.rows["security_group"] {
		id := row[0].Value.(string)
		if owner, known := row.Get("owner_id").(string); behind[id] || (known && owner != x.account) {
			continue
		}
		if r := x.opened([]string{id}, true, true); len(r.ports) > 0 {
			r.groups = nil // the record is the group
			records = append(records, reachable("security_group", id, row.Get("group_name"), "accepts every address, but no public address was found behind it", r))
		}
	}
	return records, true
}

func number(v any) (int, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := strconv.Atoi(n.String())
	return i, err == nil
}

func transport(protocol any) []string {
	switch protocol {
	case "UDP", "QUIC":
		return []string{"udp"}
	case "TCP_UDP", "TCP_QUIC":
		return []string{"tcp", "udp"}
	}
	return []string{"tcp"}
}

// covers tells whether an entry of world_open_ports includes a port.
func covers(entry, protocol string, port int) bool {
	if entry == "all" {
		return true
	}
	name, ports, found := strings.Cut(entry, "/")
	if name != protocol {
		return false
	}
	if !found {
		return true
	}
	from, to, _ := strings.Cut(ports, "-")
	low, err := strconv.Atoi(from)
	if err != nil {
		return false
	}
	high := low
	if to != "" {
		if high, err = strconv.Atoi(to); err != nil {
			return false
		}
	}
	return low <= port && port <= high
}
