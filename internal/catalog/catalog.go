// Package catalog is the single source of truth for what bornage may read.
// Allowed operations, projected fields, response validation, SQL columns,
// graph references and the generated IAM policy all derive from it.
package catalog

import "strings"

// Field is one value bornage is willing to return. Anything a service sends
// that has no Field here is dropped before it reaches bornage's output.
type Field struct {
	Name     string   // canonical name, matching the Steampipe column when one exists
	Path     string   // JMESPath relative to one item
	SQL      string   // SQL expression, empty when the field is AWS CLI only
	Kind     Kind     // validation rule applied to every value
	List     bool     // the value is a list of Kind
	Comma    bool     // the list arrives as one comma separated string
	Ref      string   // node type this value points at
	Part     bool     // the item is a part of Ref, so trace goes from the whole to the part
	Default  bool     // returned when no fields are requested
	Volatile bool     // changes on its own, so diff ignores it
	Enum     []string // accepted filter values, checked before anything runs
	// Arg takes the value from this argument of the call instead of the
	// answer, for an API that does not repeat what it was asked about.
	Arg string
	// Among is a JMESPath over the whole answer to a list of strings. Only
	// the values of the field that are also in that list are kept.
	Among string
}

// Step lists the values that the next call takes as an argument, for an API
// that answers for one parent, or only for names it is given.
type Step struct {
	Command string
	Extra   []string // the same as in Op
	Items   string   // JMESPath to a list of strings
	Flag    string   // argument of every later call
	Batch   int      // values per call, one when zero
	ARN     bool     // the values are ARNs, not names
	Action  string
	// NativePageSize is the same as in Op.
	NativePageSize bool
}

// Op is one read-only AWS CLI operation.
type Op struct {
	Service string
	Command string
	Node    string   // node type of each item
	Items   string   // JMESPath of the item list
	Group   string   // optional parent list when ownership sits on the parent
	Owner   string   // JMESPath of an account ID or ARN that must match the target
	Extra   []string // fixed additional arguments, {region} and {account} become those of the target
	// Given names the arguments that the caller fills in, see Lookups.
	Given []string
	// Public holds the arguments that limit the list to what is shared with
	// everyone, when the answer itself does not say.
	Public []string
	Steps  []Step // lists read first, whose values become arguments
	// PageSize is how many items to ask for per request, 100 when zero.
	PageSize int
	// NativePageSize marks an API parameter called PageSize. The AWS CLI then
	// takes --page-size as manual paging, which rules out --max-items.
	NativePageSize bool
	// Unpaged marks an API that returns everything at once. The AWS CLI then
	// knows neither --max-items nor --page-size.
	Unpaged bool
	// Unset marks an API that answers with an error when nothing is
	// configured. The item is then returned without values.
	Unset bool
	// OnRequest keeps an operation out of a snapshot that names no
	// operations: one call per bucket, function, snapshot or target group,
	// facts about AWS and not about the account, or an optional permission.
	OnRequest bool
	// Optional marks an operation that needs a permission most readers can do
	// without. The generated policy leaves it out unless asked, and commands
	// that combine reads work without it and say so.
	Optional bool
	// Global marks a service without Regions. AWS counts its requests as made
	// to one fixed Region, so a condition on the Region would deny them.
	Global bool
	// More is the JMESPath that tells whether items are left, for an API that
	// the AWS CLI does not page.
	More string
	// Extends marks items that add references to a node of another type with
	// the same key, instead of being nodes themselves.
	Extends string
	Table   string  // Steampipe table, empty when not available through SQL
	Action  string  // IAM action required
	Fields  []Field // Fields[0] is the item key
	// Kube is set for what comes from a Kubernetes cluster instead of AWS.
	Kube *KubeList
}

func (o *Op) Name() string { return o.Service + " " + o.Command }

func (o *Op) Field(name string) *Field {
	for i := range o.Fields {
		if o.Fields[i].Name == name {
			return &o.Fields[i]
		}
	}
	return nil
}

func (o *Op) Key() *Field { return &o.Fields[0] }

// Actions returns every IAM action the operation needs.
func (o *Op) Actions() []string {
	var out []string
	for _, s := range o.Steps {
		out = append(out, s.Action)
	}
	return append(out, o.Action)
}

// Select resolves field names. No names means the default set, "*" means all.
// The key is always present so every record stays identifiable.
func (o *Op) Select(names []string, sql bool) ([]*Field, bool) {
	all := len(names) == 1 && names[0] == "*"
	var out []*Field
	if len(names) == 0 || all {
		for i := range o.Fields {
			f := &o.Fields[i]
			if (all || f.Default || i == 0) && (!sql || f.SQL != "") {
				out = append(out, f)
			}
		}
		return out, true
	}
	seen := map[string]bool{}
	for _, n := range names {
		f := o.Field(n)
		if f == nil || seen[n] || (sql && f.SQL == "") {
			return nil, false
		}
		seen[n] = true
		out = append(out, f)
	}
	if !seen[o.Key().Name] {
		out = append([]*Field{o.Key()}, out...)
	}
	return out, true
}

func Find(name string) *Op {
	for i := range Ops {
		if Ops[i].Name() == name {
			return &Ops[i]
		}
	}
	return nil
}

func FindTable(table string) *Op {
	for i := range Ops {
		if Ops[i].Table != "" && Ops[i].Table == strings.ToLower(table) {
			return &Ops[i]
		}
	}
	return nil
}

const nameTag = "(Tags[?Key=='Name'].Value)[0]"

var (
	instanceStates = []string{"pending", "running", "shutting-down", "terminated", "stopping", "stopped"}
	alarmStates    = []string{"OK", "ALARM", "INSUFFICIENT_DATA"}
	volumeStates   = []string{"creating", "available", "in-use", "deleting", "deleted", "error"}
	natStates      = []string{"pending", "failed", "available", "deleting", "deleted"}
	natTypes       = []string{"private", "public"}
	endpointTypes  = []string{"Interface", "Gateway", "GatewayLoadBalancer", "Resource", "ServiceNetwork", "Tunnel"}
	targetTypes    = []string{"instance", "ip", "lambda", "alb"}
	certStates     = []string{"PENDING_VALIDATION", "ISSUED", "INACTIVE", "EXPIRED", "VALIDATION_TIMED_OUT", "REVOKED", "FAILED"}
	certTypes      = []string{"IMPORTED", "AMAZON_ISSUED", "PRIVATE"}
)

const (
	world     = "IpRanges[?CidrIp=='0.0.0.0/0']"
	worldIPv6 = "Ipv6Ranges[?CidrIpv6=='::/0']"
	everyone  = "Grantee.URI=='http://acs.amazonaws.com/groups/global/AllUsers'"
	anyone    = "Grantee.URI=='http://acs.amazonaws.com/groups/global/AuthenticatedUsers'"
	igw       = "[?starts_with(@,'igw-')]"
)

// openPorts lists what the matching rules open: all, icmp, tcp/443 or
// tcp/8000-8100.
func openPorts(match string) string {
	rules := func(more string) string { return "IpPermissions[?" + match + "&&" + more + "]." }
	const ported = "IpProtocol!='-1'&&FromPort!=`null`&&!starts_with(IpProtocol,'icmp')"
	return "[" + strings.Join([]string{
		rules("IpProtocol=='-1'") + "join('',['all'])",
		rules("IpProtocol!='-1'&&(FromPort==`null`||starts_with(IpProtocol,'icmp'))") + "IpProtocol",
		rules(ported+"&&FromPort==ToPort") + "join('/',[IpProtocol,to_string(FromPort)])",
		rules(ported+"&&FromPort!=ToPort") + "join('/',[IpProtocol,join('-',[to_string(FromPort),to_string(ToPort)])])",
	}, ",") + "][] | [?@]"
}

// allowsAll finds the statements that allow every action on every resource
// without a condition, in a list of policy documents. IAM accepts one value or a list
// for each part.
const allowsAll = ".Statement[] | [?Effect=='Allow' && !Condition && (contains([Action][],'*') || contains([Action][],'*:*')) && contains([Resource][],'*')]"

func name() Field {
	return Field{Name: "name", Path: nameTag, SQL: "tags ->> 'Name'", Kind: Text}
}

// buckets lists the buckets of the target's Region, as s3api list-buckets does.
var buckets = []Step{{Command: "list-buckets", Extra: []string{"--bucket-region", "{region}"}, Items: "Buckets[].Name", Flag: "--bucket", Action: "s3:ListAllMyBuckets"}}

// S3 answers about one bucket without repeating its name.
var bucketName = Field{Name: "bucket_name", Arg: "--bucket", Kind: Slug, Default: true}

func accessBlock(key Field) []Field {
	return []Field{key,
		{Name: "ignore_public_acls", Path: "IgnorePublicAcls", Kind: Bool, Default: true},
		{Name: "restrict_public_buckets", Path: "RestrictPublicBuckets", Kind: Bool, Default: true},
		{Name: "block_public_acls", Path: "BlockPublicAcls", Kind: Bool, Default: true},
		{Name: "block_public_policy", Path: "BlockPublicPolicy", Kind: Bool, Default: true}}
}

// sharing says who may restore a database snapshot.
func sharing(key, path, attributes string) []Field {
	with := attributes + "[?AttributeName=='restore'].AttributeValues[]"
	return []Field{{Name: key, Path: path, Kind: Slug, Default: true},
		{Name: "is_public", Path: "contains(not_null(" + with + ",`[]`),'all')", Kind: Bool, Default: true},
		{Name: "shared_account_ids", Path: with + " | [?@!='all']", Kind: Account, List: true, Default: true}}
}

// Ops is ordered for display. Adding an entry widens what an agent can read,
// so treat a change here as a security change.
var Ops = []Op{
	{
		Service: "ec2", Command: "describe-instances", Node: "instance", PageSize: 1000,
		Group: "Reservations", Items: "Instances", Owner: "OwnerId",
		Table: "aws_ec2_instance", Action: "ec2:DescribeInstances",
		Fields: []Field{
			{Name: "instance_id", Path: "InstanceId", SQL: "instance_id", Kind: ID, Default: true},
			{Name: "instance_state", Path: "State.Name", SQL: "instance_state", Kind: Slug, Default: true, Enum: instanceStates},
			{Name: "instance_type", Path: "InstanceType", SQL: "instance_type", Kind: Slug, Default: true},
			name(),
			{Name: "launch_time", Path: "LaunchTime", SQL: "launch_time", Kind: Time},
			{Name: "image_id", Path: "ImageId", SQL: "image_id", Kind: ID},
			{Name: "placement_availability_zone", Path: "Placement.AvailabilityZone", SQL: "placement_availability_zone", Kind: Slug},
			{Name: "private_ip_address", Path: "PrivateIpAddress", SQL: "host(private_ip_address)", Kind: IP},
			{Name: "state_changed_at", Path: "StateTransitionReason", Kind: ReasonTime},
			{Name: "iam_instance_profile_arn", Path: "IamInstanceProfile.Arn", SQL: "iam_instance_profile_arn", Kind: ARN},
			{Name: "subnet_id", Path: "SubnetId", SQL: "subnet_id", Kind: ID, Ref: "subnet"},
			{Name: "vpc_id", Path: "VpcId", SQL: "vpc_id", Kind: ID, Ref: "vpc"},
			{Name: "security_group_ids", Path: "SecurityGroups[].GroupId", Kind: ID, List: true, Ref: "security_group"},
			{Name: "eks_cluster_name", Path: "(Tags[?Key=='aws:eks:cluster-name'||Key=='eks:eks-cluster-name'].Value)[0]", Kind: Slug},
			{Name: "imds_v1", Path: "MetadataOptions.HttpEndpoint=='enabled'&&MetadataOptions.HttpTokens=='optional'", Kind: Bool},
		},
	},
	{
		// Who published the image behind each instance. AWS puts the account ID
		// in the alias when there is none, which would hide the difference.
		Service: "ec2", Command: "describe-instance-image-metadata", Node: "instance_image", PageSize: 1000, Items: "InstanceImageMetadata",
		Owner: "OwnerId", Action: "ec2:DescribeInstanceImageMetadata",
		Fields: []Field{
			{Name: "instance_id", Path: "InstanceId", Kind: ID, Default: true},
			{Name: "image_id", Path: "ImageMetadata.ImageId", Kind: ID, Default: true},
			{Name: "image_owner_alias", Path: "[ImageMetadata][?ImageOwnerAlias!=OwnerId].ImageOwnerAlias | [0]", Kind: Slug, Default: true},
			{Name: "image_owner_id", Path: "ImageMetadata.OwnerId", Kind: Account, Default: true},
			{Name: "image_public", Path: "ImageMetadata.IsPublic", Kind: Bool, Default: true},
			{Name: "image_name", Path: "ImageMetadata.Name", Kind: Text},
			{Name: "image_deprecation_time", Path: "ImageMetadata.DeprecationTime", Kind: Time},
		},
	},
	{
		Service: "ec2", Command: "describe-images", Node: "image", PageSize: 1000, Items: "Images",
		Extra: []string{"--owners", "self"}, Owner: "OwnerId",
		Table: "aws_ec2_ami", Action: "ec2:DescribeImages",
		Fields: []Field{
			{Name: "image_id", Path: "ImageId", SQL: "image_id", Kind: ID, Default: true},
			{Name: "name", Path: "Name", SQL: "name", Kind: Text, Default: true},
			{Name: "state", Path: "State", SQL: "state", Kind: Slug, Default: true},
			{Name: "public", Path: "Public", SQL: "public", Kind: Bool, Default: true},
			{Name: "creation_date", Path: "CreationDate", SQL: "creation_date", Kind: Time, Default: true},
		},
	},
	{
		Service: "ec2", Command: "describe-snapshots", Node: "snapshot", PageSize: 1000, Items: "Snapshots",
		Extra: []string{"--owner-ids", "self"}, Public: []string{"--restorable-by-user-ids", "all"}, Owner: "OwnerId",
		Table: "aws_ebs_snapshot", Action: "ec2:DescribeSnapshots",
		Fields: []Field{
			{Name: "snapshot_id", Path: "SnapshotId", SQL: "snapshot_id", Kind: ID, Default: true},
			{Name: "state", Path: "State", SQL: "state", Kind: Slug, Default: true},
			{Name: "volume_size", Path: "VolumeSize", SQL: "volume_size", Kind: Number, Default: true},
			{Name: "encrypted", Path: "Encrypted", SQL: "encrypted", Kind: Bool, Default: true},
			{Name: "start_time", Path: "StartTime", SQL: "start_time", Kind: Time, Default: true},
			name(),
			{Name: "volume_id", Path: "VolumeId", SQL: "volume_id", Kind: ID},
		},
	},
	{
		// block-all-sharing also makes snapshots private that are still shared.
		Service: "ec2", Command: "get-snapshot-block-public-access-state", Node: "snapshot_sharing", Items: "[@]",
		Action: "ec2:GetSnapshotBlockPublicAccessState", Unpaged: true,
		Fields: []Field{{Name: "state", Path: "State", Kind: Slug, Default: true}},
	},
	{
		// Whether the account stops the internet gateways of its VPCs.
		Service: "ec2", Command: "describe-vpc-block-public-access-options", Node: "vpc_access_block", Items: "[VpcBlockPublicAccessOptions]",
		Owner: "AwsAccountId", Action: "ec2:DescribeVpcBlockPublicAccessOptions", Unpaged: true,
		Fields: []Field{
			{Name: "region", Path: "AwsRegion", Kind: Slug, Default: true},
			{Name: "internet_gateway_block_mode", Path: "InternetGatewayBlockMode", Kind: Slug, Default: true},
			{Name: "state", Path: "State", Kind: Slug, Default: true},
			{Name: "managed_by", Path: "ManagedBy", Kind: Slug, Default: true},
			{Name: "exclusions_allowed", Path: "ExclusionsAllowed", Kind: Slug},
			{Name: "last_update_time", Path: "LastUpdateTimestamp", Kind: Time},
		},
	},
	{
		// The AWS CLI does not page this call, and the API refuses it without a
		// size. An account can have 50 unless AWS raised the limit.
		Service: "ec2", Command: "describe-vpc-block-public-access-exclusions", Node: "vpc_access_exclusion", Items: "VpcBlockPublicAccessExclusions",
		Extra: []string{"--max-results", "1000"}, Owner: "ResourceArn", Action: "ec2:DescribeVpcBlockPublicAccessExclusions", Unpaged: true,
		Fields: []Field{
			{Name: "exclusion_id", Path: "ExclusionId", Kind: Slug, Default: true},
			{Name: "resource_arn", Path: "ResourceArn", Kind: ARN, Default: true},
			{Name: "internet_gateway_exclusion_mode", Path: "InternetGatewayExclusionMode", Kind: Slug, Default: true},
			{Name: "state", Path: "State", Kind: Slug, Default: true},
			{Name: "creation_time", Path: "CreationTimestamp", Kind: Time},
		},
	},
	{
		Service: "ec2", Command: "describe-volumes", Node: "volume", PageSize: 1000, Items: "Volumes",
		Table: "aws_ebs_volume", Action: "ec2:DescribeVolumes",
		Fields: []Field{
			{Name: "volume_id", Path: "VolumeId", SQL: "volume_id", Kind: ID, Default: true},
			{Name: "state", Path: "State", SQL: "state", Kind: Slug, Default: true, Enum: volumeStates},
			{Name: "volume_type", Path: "VolumeType", SQL: "volume_type", Kind: Slug, Default: true},
			{Name: "size", Path: "Size", SQL: "size", Kind: Number, Default: true},
			{Name: "encrypted", Path: "Encrypted", SQL: "encrypted", Kind: Bool, Default: true},
			name(),
			{Name: "availability_zone", Path: "AvailabilityZone", SQL: "availability_zone", Kind: Slug},
			{Name: "create_time", Path: "CreateTime", SQL: "create_time", Kind: Time},
			{Name: "attached_instance_ids", Path: "Attachments[].InstanceId", Kind: ID, List: true, Ref: "instance"},
		},
	},
	{
		// Security groups, subnets, VPCs and interfaces can legitimately belong
		// to another account through resource sharing. Their owner is reported,
		// not enforced.
		Service: "ec2", Command: "describe-security-groups", Node: "security_group", PageSize: 1000, Items: "SecurityGroups",
		Table: "aws_vpc_security_group", Action: "ec2:DescribeSecurityGroups",
		Fields: []Field{
			{Name: "group_id", Path: "GroupId", SQL: "group_id", Kind: ID, Default: true},
			{Name: "group_name", Path: "GroupName", SQL: "group_name", Kind: Text, Default: true},
			{Name: "vpc_id", Path: "VpcId", SQL: "vpc_id", Kind: ID, Ref: "vpc", Default: true},
			{Name: "owner_id", Path: "OwnerId", SQL: "owner_id", Kind: Account},
			{Name: "world_open_rules", Path: "length(not_null(IpPermissions,`[]`)[?IpRanges[?CidrIp=='0.0.0.0/0'] || Ipv6Ranges[?CidrIpv6=='::/0']])", Kind: Number, Default: true},
			{Name: "world_open_ports", Path: openPorts(world), Kind: Slug, List: true, Default: true},
			{Name: "world_open_ports_ipv6", Path: openPorts(worldIPv6), Kind: Slug, List: true},
			{Name: "ingress_group_ids", Path: "IpPermissions[].UserIdGroupPairs[].GroupId", Kind: ID, List: true, Ref: "security_group"},
			{Name: "egress_group_ids", Path: "IpPermissionsEgress[].UserIdGroupPairs[].GroupId", Kind: ID, List: true, Ref: "security_group"},
		},
	},
	{
		Service: "ec2", Command: "describe-network-interfaces", Node: "network_interface", PageSize: 1000, Items: "NetworkInterfaces",
		Table: "aws_ec2_network_interface", Action: "ec2:DescribeNetworkInterfaces",
		Fields: []Field{
			{Name: "network_interface_id", Path: "NetworkInterfaceId", SQL: "network_interface_id", Kind: ID, Default: true},
			{Name: "status", Path: "Status", SQL: "status", Kind: Slug, Default: true},
			{Name: "interface_type", Path: "InterfaceType", SQL: "interface_type", Kind: Slug, Default: true},
			{Name: "private_ip_address", Path: "PrivateIpAddress", SQL: "host(private_ip_address)", Kind: IP},
			{Name: "owner_id", Path: "OwnerId", SQL: "owner_id", Kind: Account},
			{Name: "subnet_id", Path: "SubnetId", SQL: "subnet_id", Kind: ID, Ref: "subnet"},
			{Name: "vpc_id", Path: "VpcId", SQL: "vpc_id", Kind: ID, Ref: "vpc"},
			{Name: "private_ip_addresses", Path: "PrivateIpAddresses[].PrivateIpAddress", Kind: IP, List: true},
			{Name: "public_ips", Path: "PrivateIpAddresses[].Association.PublicIp", Kind: IP, List: true},
			{Name: "ipv6_addresses", Path: "Ipv6Addresses[].Ipv6Address", Kind: IP, List: true},
			{Name: "managed_by", Path: "RequesterManaged && (starts_with(not_null(Description,''),'ELB ') && 'amazon-elb' || Description=='RDSNetworkInterface' && 'amazon-rds' || ([RequesterId][?@] | [?starts_with(@,'amazon-')] | [0])) || null", Kind: Slug},
			{Name: "attached_instance_id", Path: "Attachment.InstanceId", SQL: "attached_instance_id", Kind: ID, Ref: "instance"},
			{Name: "security_group_ids", Path: "Groups[].GroupId", Kind: ID, List: true, Ref: "security_group"},
		},
	},
	{
		Service: "ec2", Command: "describe-subnets", Node: "subnet", PageSize: 1000, Items: "Subnets",
		Table: "aws_vpc_subnet", Action: "ec2:DescribeSubnets",
		Fields: []Field{
			{Name: "subnet_id", Path: "SubnetId", SQL: "subnet_id", Kind: ID, Default: true},
			{Name: "vpc_id", Path: "VpcId", SQL: "vpc_id", Kind: ID, Ref: "vpc", Default: true},
			{Name: "availability_zone", Path: "AvailabilityZone", SQL: "availability_zone", Kind: Slug, Default: true},
			{Name: "available_ip_address_count", Path: "AvailableIpAddressCount", SQL: "available_ip_address_count", Kind: Number, Default: true, Volatile: true},
			name(),
			{Name: "cidr_block", Path: "CidrBlock", SQL: "cidr_block::text", Kind: CIDR},
			{Name: "map_public_ip_on_launch", Path: "MapPublicIpOnLaunch", SQL: "map_public_ip_on_launch", Kind: Bool},
			{Name: "owner_id", Path: "OwnerId", SQL: "owner_id", Kind: Account},
		},
	},
	{
		Service: "ec2", Command: "describe-vpcs", Node: "vpc", PageSize: 1000, Items: "Vpcs",
		Table: "aws_vpc", Action: "ec2:DescribeVpcs",
		Fields: []Field{
			{Name: "vpc_id", Path: "VpcId", SQL: "vpc_id", Kind: ID, Default: true},
			{Name: "state", Path: "State", SQL: "state", Kind: Slug, Default: true},
			{Name: "is_default", Path: "IsDefault", SQL: "is_default", Kind: Bool, Default: true},
			name(),
			{Name: "cidr_block", Path: "CidrBlock", SQL: "cidr_block::text", Kind: CIDR},
			{Name: "owner_id", Path: "OwnerId", SQL: "owner_id", Kind: Account},
		},
	},
	{
		// A subnet without an explicit association uses the main route table of
		// its VPC. The API does not list that link. trace adds it.
		Service: "ec2", Command: "describe-route-tables", Node: "route_table", Items: "RouteTables",
		Table: "aws_vpc_route_table", Action: "ec2:DescribeRouteTables",
		Fields: []Field{
			{Name: "route_table_id", Path: "RouteTableId", SQL: "route_table_id", Kind: ID, Default: true},
			{Name: "vpc_id", Path: "VpcId", SQL: "vpc_id", Kind: ID, Ref: "vpc", Default: true},
			{Name: "main", Path: "contains(not_null(Associations[].Main,`[]`),`true`)", Kind: Bool, Default: true},
			{Name: "default_route_target", Path: "Routes[?DestinationCidrBlock=='0.0.0.0/0'].[GatewayId,NatGatewayId,TransitGatewayId,NetworkInterfaceId,VpcPeeringConnectionId][] | [?@!=`null`] | [0]", Kind: ID, Default: true},
			{Name: "blackhole_routes", Path: "length(not_null(Routes,`[]`)[?State=='blackhole'])", Kind: Number, Default: true},
			name(),
			{Name: "owner_id", Path: "OwnerId", SQL: "owner_id", Kind: Account},
			{Name: "subnet_ids", Path: "Associations[].SubnetId", Kind: ID, List: true, Ref: "subnet"},
			{Name: "internet_gateway_ids", Path: "Routes[].GatewayId | " + igw, Kind: ID, List: true, Ref: "internet_gateway"},
			{Name: "ipv6_internet_gateway_ids", Path: "Routes[?DestinationIpv6CidrBlock].GatewayId | " + igw, Kind: ID, List: true},
			{Name: "vpc_endpoint_ids", Path: "Routes[].GatewayId | [?starts_with(@,'vpce-')]", Kind: ID, List: true, Ref: "vpc_endpoint"},
			{Name: "nat_gateway_ids", Path: "Routes[].NatGatewayId", Kind: ID, List: true, Ref: "nat_gateway"},
			{Name: "network_interface_ids", Path: "Routes[].NetworkInterfaceId", Kind: ID, List: true, Ref: "network_interface"},
		},
	},
	{
		Service: "ec2", Command: "describe-internet-gateways", Node: "internet_gateway", PageSize: 1000, Items: "InternetGateways",
		Table: "aws_vpc_internet_gateway", Action: "ec2:DescribeInternetGateways",
		Fields: []Field{
			{Name: "internet_gateway_id", Path: "InternetGatewayId", SQL: "internet_gateway_id", Kind: ID, Default: true},
			name(),
			{Name: "owner_id", Path: "OwnerId", SQL: "owner_id", Kind: Account},
			{Name: "vpc_ids", Path: "Attachments[].VpcId", Kind: ID, List: true, Ref: "vpc", Default: true},
		},
	},
	{
		Service: "ec2", Command: "describe-nat-gateways", Node: "nat_gateway", PageSize: 1000, Items: "NatGateways",
		Table: "aws_vpc_nat_gateway", Action: "ec2:DescribeNatGateways",
		Fields: []Field{
			{Name: "nat_gateway_id", Path: "NatGatewayId", SQL: "nat_gateway_id", Kind: ID, Default: true},
			{Name: "state", Path: "State", SQL: "state", Kind: Slug, Default: true, Enum: natStates},
			{Name: "connectivity_type", Path: "ConnectivityType", Kind: Slug, Default: true, Enum: natTypes},
			name(),
			{Name: "create_time", Path: "CreateTime", SQL: "create_time", Kind: Time},
			{Name: "public_ips", Path: "NatGatewayAddresses[].PublicIp", Kind: IP, List: true},
			{Name: "vpc_id", Path: "VpcId", SQL: "vpc_id", Kind: ID, Ref: "vpc", Default: true},
			{Name: "subnet_id", Path: "SubnetId", SQL: "subnet_id", Kind: ID, Ref: "subnet", Default: true},
			{Name: "allocation_ids", Path: "NatGatewayAddresses[].AllocationId", Kind: ID, List: true, Ref: "elastic_ip"},
			{Name: "network_interface_ids", Path: "NatGatewayAddresses[].NetworkInterfaceId", Kind: ID, List: true, Ref: "network_interface"},
		},
	},
	{
		Service: "ec2", Command: "describe-addresses", Node: "elastic_ip", Items: "Addresses",
		Table: "aws_vpc_eip", Action: "ec2:DescribeAddresses", Unpaged: true,
		Fields: []Field{
			{Name: "allocation_id", Path: "AllocationId", SQL: "allocation_id", Kind: ID, Default: true},
			{Name: "public_ip", Path: "PublicIp", SQL: "host(public_ip)", Kind: IP, Default: true},
			{Name: "associated", Path: "AssociationId!=`null`", Kind: Bool, Default: true},
			name(),
			{Name: "private_ip_address", Path: "PrivateIpAddress", SQL: "host(private_ip_address)", Kind: IP},
			{Name: "instance_id", Path: "InstanceId", SQL: "instance_id", Kind: ID, Ref: "instance"},
			{Name: "network_interface_id", Path: "NetworkInterfaceId", SQL: "network_interface_id", Kind: ID, Ref: "network_interface"},
		},
	},
	{
		// Route tables already point at gateway endpoints through their routes.
		// route_table_ids has no Ref, or every pair would form a loop.
		Service: "ec2", Command: "describe-vpc-endpoints", Node: "vpc_endpoint", PageSize: 1000, Items: "VpcEndpoints",
		Table: "aws_vpc_endpoint", Action: "ec2:DescribeVpcEndpoints",
		Fields: []Field{
			{Name: "vpc_endpoint_id", Path: "VpcEndpointId", SQL: "vpc_endpoint_id", Kind: ID, Default: true},
			{Name: "vpc_endpoint_type", Path: "VpcEndpointType", SQL: "vpc_endpoint_type", Kind: Slug, Default: true, Enum: endpointTypes},
			{Name: "service_name", Path: "ServiceName", SQL: "service_name", Kind: Slug, Default: true},
			{Name: "state", Path: "State", SQL: "state", Kind: Slug, Default: true},
			name(),
			{Name: "private_dns_enabled", Path: "PrivateDnsEnabled", SQL: "private_dns_enabled", Kind: Bool},
			{Name: "creation_timestamp", Path: "CreationTimestamp", SQL: "creation_timestamp", Kind: Time},
			{Name: "owner_id", Path: "OwnerId", SQL: "owner_id", Kind: Account},
			{Name: "route_table_ids", Path: "RouteTableIds[]", Kind: ID, List: true},
			{Name: "vpc_id", Path: "VpcId", SQL: "vpc_id", Kind: ID, Ref: "vpc"},
			{Name: "subnet_ids", Path: "SubnetIds[]", Kind: ID, List: true, Ref: "subnet"},
			{Name: "network_interface_ids", Path: "NetworkInterfaceIds[]", Kind: ID, List: true, Ref: "network_interface"},
			{Name: "security_group_ids", Path: "Groups[].GroupId", Kind: ID, List: true, Ref: "security_group"},
		},
	},
	{
		// Steampipe splits load balancers across tables, so SQL is not offered.
		Service: "elbv2", Command: "describe-load-balancers", Node: "load_balancer", Items: "LoadBalancers",
		Owner: "LoadBalancerArn", Action: "elasticloadbalancing:DescribeLoadBalancers", NativePageSize: true,
		Fields: []Field{
			{Name: "name", Path: "LoadBalancerName", Kind: Slug, Default: true},
			{Name: "type", Path: "Type", Kind: Slug, Default: true},
			{Name: "scheme", Path: "Scheme", Kind: Slug, Default: true},
			{Name: "state_code", Path: "State.Code", Kind: Slug, Default: true},
			{Name: "dns_name", Path: "DNSName", Kind: Domain},
			{Name: "created_time", Path: "CreatedTime", Kind: Time},
			{Name: "vpc_id", Path: "VpcId", Kind: ID, Ref: "vpc"},
			{Name: "subnet_ids", Path: "AvailabilityZones[].SubnetId", Kind: ID, List: true, Ref: "subnet"},
			{Name: "security_group_ids", Path: "SecurityGroups[]", Kind: ID, List: true, Ref: "security_group"},
		},
	},
	{
		// The older kind, which Kubernetes still creates for a Service unless
		// the AWS Load Balancer Controller is installed. The answer names no
		// account, like the one for buckets.
		Service: "elb", Command: "describe-load-balancers", Node: "classic_load_balancer", Items: "LoadBalancerDescriptions",
		Action: "elasticloadbalancing:DescribeLoadBalancers", NativePageSize: true,
		Fields: []Field{
			{Name: "name", Path: "LoadBalancerName", Kind: Slug, Default: true},
			{Name: "scheme", Path: "Scheme", Kind: Slug, Default: true},
			{Name: "ports", Path: "ListenerDescriptions[].Listener.join('/',['tcp',to_string(LoadBalancerPort)])", Kind: Slug, List: true, Default: true},
			{Name: "dns_name", Path: "DNSName", Kind: Domain},
			{Name: "created_time", Path: "CreatedTime", Kind: Time},
			{Name: "vpc_id", Path: "VPCId", Kind: ID, Ref: "vpc"},
			{Name: "subnet_ids", Path: "Subnets[]", Kind: ID, List: true, Ref: "subnet"},
			{Name: "security_group_ids", Path: "SecurityGroups[]", Kind: ID, List: true, Ref: "security_group"},
			{Name: "instance_ids", Path: "Instances[].InstanceId", Kind: ID, List: true, Ref: "instance", Default: true},
		},
	},
	{
		Service: "elbv2", Command: "describe-target-groups", Node: "target_group", Items: "TargetGroups",
		Owner: "TargetGroupArn", Table: "aws_ec2_target_group", Action: "elasticloadbalancing:DescribeTargetGroups", NativePageSize: true,
		Fields: []Field{
			{Name: "target_group_name", Path: "TargetGroupName", SQL: "target_group_name", Kind: Slug, Default: true},
			{Name: "target_type", Path: "TargetType", SQL: "target_type", Kind: Slug, Default: true, Enum: targetTypes},
			{Name: "protocol", Path: "Protocol", SQL: "protocol", Kind: Slug, Default: true},
			{Name: "port", Path: "Port", SQL: "port", Kind: Number, Default: true},
			{Name: "health_check_enabled", Path: "HealthCheckEnabled", SQL: "health_check_enabled", Kind: Bool},
			{Name: "vpc_id", Path: "VpcId", SQL: "vpc_id", Kind: ID, Ref: "vpc"},
			{Name: "load_balancer_names", Path: "LoadBalancerArns[]", Kind: ELBName, List: true, Ref: "load_balancer", Default: true},
		},
	},
	{
		// AWS names the target group only in the question. A target is an
		// instance, an address, a function or an application load balancer.
		Service: "elbv2", Command: "describe-target-health", Node: "target_health", Items: "[@]", Extends: "target_group",
		Steps: []Step{{Command: "describe-target-groups", Items: "TargetGroups[].TargetGroupArn", Flag: "--target-group-arn", ARN: true,
			Action: "elasticloadbalancing:DescribeTargetGroups", NativePageSize: true}},
		Action: "elasticloadbalancing:DescribeTargetHealth", Unpaged: true, OnRequest: true,
		Fields: []Field{
			{Name: "target_group_name", Arg: "--target-group-arn", Kind: ELBName, Default: true},
			{Name: "instance_ids", Path: "TargetHealthDescriptions[?starts_with(Target.Id,'i-')].Target.Id", Kind: ID, List: true, Ref: "instance", Default: true},
			{Name: "ip_addresses", Path: "TargetHealthDescriptions[?!starts_with(Target.Id,'i-')&&!starts_with(Target.Id,'arn:')].Target.Id", Kind: IP, List: true, Default: true},
			{Name: "function_names", Path: "TargetHealthDescriptions[?contains(Target.Id,':lambda:')].Target.Id", Kind: ARNName, List: true, Ref: "function", Default: true},
			{Name: "load_balancer_names", Path: "TargetHealthDescriptions[?contains(Target.Id,':loadbalancer/')].Target.Id", Kind: ELBName, List: true, Ref: "load_balancer"},
			{Name: "ports", Path: "TargetHealthDescriptions[].Target.Port | [].to_string(@)", Kind: Slug, List: true, Default: true},
			{Name: "states", Path: "TargetHealthDescriptions[].TargetHealth.State", Kind: Slug, List: true, Default: true, Volatile: true},
		},
	},
	{
		// Only the default certificate of a listener is listed here. Extra ones
		// need another call per listener. Default actions can hold an OpenID
		// client secret, which has no Field.
		Service: "elbv2", Command: "describe-listeners", Node: "listener", Items: "Listeners",
		Owner: "ListenerArn", Action: "elasticloadbalancing:DescribeListeners", NativePageSize: true,
		Steps: []Step{{Command: "describe-load-balancers", Items: "LoadBalancers[].LoadBalancerArn", Flag: "--load-balancer-arn", ARN: true,
			Action: "elasticloadbalancing:DescribeLoadBalancers", NativePageSize: true}},
		Fields: []Field{
			{Name: "listener_arn", Path: "ListenerArn", Kind: ARN, Default: true},
			{Name: "load_balancer_name", Path: "LoadBalancerArn", Kind: ELBName, Ref: "load_balancer", Part: true, Default: true},
			{Name: "port", Path: "Port", Kind: Number, Default: true},
			{Name: "protocol", Path: "Protocol", Kind: Slug, Default: true},
			{Name: "default_action_types", Path: "DefaultActions[].Type", Kind: Slug, List: true, Default: true},
			{Name: "certificate_arns", Path: "Certificates[].CertificateArn", Kind: ARN, List: true, Ref: "certificate", Default: true},
			{Name: "target_group_names", Path: "[DefaultActions[].TargetGroupArn,DefaultActions[].ForwardConfig.TargetGroups[].TargetGroupArn][]", Kind: ELBName, List: true, Ref: "target_group"},
		},
	},
	{
		Service: "autoscaling", Command: "describe-auto-scaling-groups", Node: "auto_scaling_group", Items: "AutoScalingGroups",
		Owner: "AutoScalingGroupARN", Table: "aws_ec2_autoscaling_group", Action: "autoscaling:DescribeAutoScalingGroups",
		Fields: []Field{
			{Name: "name", Path: "AutoScalingGroupName", SQL: "name", Kind: Text, Default: true},
			{Name: "min_size", Path: "MinSize", SQL: "min_size", Kind: Number, Default: true},
			{Name: "desired_capacity", Path: "DesiredCapacity", SQL: "desired_capacity", Kind: Number, Default: true},
			{Name: "max_size", Path: "MaxSize", SQL: "max_size", Kind: Number, Default: true},
			{Name: "health_check_type", Path: "HealthCheckType", SQL: "health_check_type", Kind: Text},
			{Name: "instance_ids", Path: "Instances[].InstanceId", Kind: ID, List: true, Ref: "instance"},
			{Name: "subnet_ids", Path: "VPCZoneIdentifier", Kind: ID, List: true, Comma: true, Ref: "subnet"},
			{Name: "target_group_names", Path: "TargetGroupARNs[]", Kind: ELBName, List: true, Ref: "target_group"},
		},
	},
	{
		Service: "rds", Command: "describe-db-instances", Node: "db_instance", Items: "DBInstances",
		Owner: "DBInstanceArn", Table: "aws_rds_db_instance", Action: "rds:DescribeDBInstances",
		Fields: []Field{
			{Name: "db_instance_identifier", Path: "DBInstanceIdentifier", SQL: "db_instance_identifier", Kind: Slug, Default: true},
			{Name: "status", Path: "DBInstanceStatus", SQL: "status", Kind: Slug, Default: true},
			{Name: "engine", Path: "Engine", SQL: "engine", Kind: Slug, Default: true},
			{Name: "engine_version", Path: "EngineVersion", SQL: "engine_version", Kind: Slug, Default: true},
			{Name: "class", Path: "DBInstanceClass", SQL: "class", Kind: Slug, Default: true},
			{Name: "multi_az", Path: "MultiAZ", SQL: "multi_az", Kind: Bool},
			{Name: "port", Path: "Endpoint.Port", SQL: "endpoint_port", Kind: Number},
			{Name: "allocated_storage", Path: "AllocatedStorage", SQL: "allocated_storage", Kind: Number},
			{Name: "storage_type", Path: "StorageType", SQL: "storage_type", Kind: Slug},
			{Name: "db_cluster_identifier", Path: "DBClusterIdentifier", SQL: "db_cluster_identifier", Kind: Slug},
			{Name: "publicly_accessible", Path: "PubliclyAccessible", SQL: "publicly_accessible", Kind: Bool},
			{Name: "storage_encrypted", Path: "StorageEncrypted", SQL: "storage_encrypted", Kind: Bool},
			{Name: "deletion_protection", Path: "DeletionProtection", SQL: "deletion_protection", Kind: Bool},
			{Name: "backup_retention_period", Path: "BackupRetentionPeriod", SQL: "backup_retention_period", Kind: Number},
			{Name: "vpc_id", Path: "DBSubnetGroup.VpcId", SQL: "vpc_id", Kind: ID, Ref: "vpc"},
			{Name: "subnet_ids", Path: "DBSubnetGroup.Subnets[].SubnetIdentifier", Kind: ID, List: true, Ref: "subnet"},
			{Name: "security_group_ids", Path: "VpcSecurityGroups[].VpcSecurityGroupId", Kind: ID, List: true, Ref: "security_group"},
		},
	},
	{
		// What AWS supports, the same for every account. AWS gives no dates for
		// commercial engines and for some new versions.
		Service: "rds", Command: "describe-db-major-engine-versions", Node: "db_engine_version", Items: "DBMajorEngineVersions",
		Action: "rds:DescribeDBMajorEngineVersions", OnRequest: true,
		Fields: []Field{
			{Name: "engine_version", Path: "join('/',[Engine,MajorEngineVersion])", Kind: Slug, Default: true},
			{Name: "standard_support_ends", Path: "SupportedEngineLifecycles[?ends_with(LifecycleSupportName,'-standard-support')] | [0].LifecycleSupportEndDate", Kind: Time, Default: true},
			{Name: "extended_support_ends", Path: "SupportedEngineLifecycles[?ends_with(LifecycleSupportName,'-extended-support')] | [0].LifecycleSupportEndDate", Kind: Time, Default: true},
		},
	},
	{
		// Amazon DocumentDB and Neptune clusters appear here too.
		Service: "rds", Command: "describe-db-clusters", Node: "db_cluster", Items: "DBClusters",
		Owner: "DBClusterArn", Table: "aws_rds_db_cluster", Action: "rds:DescribeDBClusters",
		Fields: []Field{
			{Name: "db_cluster_identifier", Path: "DBClusterIdentifier", SQL: "db_cluster_identifier", Kind: Slug, Default: true},
			{Name: "status", Path: "Status", SQL: "status", Kind: Slug, Default: true},
			{Name: "engine", Path: "Engine", SQL: "engine", Kind: Slug, Default: true},
			{Name: "engine_version", Path: "EngineVersion", SQL: "engine_version", Kind: Slug, Default: true},
			{Name: "multi_az", Path: "MultiAZ", SQL: "multi_az", Kind: Bool},
			{Name: "storage_encrypted", Path: "StorageEncrypted", SQL: "storage_encrypted", Kind: Bool},
			{Name: "deletion_protection", Path: "DeletionProtection", SQL: "deletion_protection", Kind: Bool},
			{Name: "backup_retention_period", Path: "BackupRetentionPeriod", SQL: "backup_retention_period", Kind: Number},
			{Name: "db_instance_identifiers", Path: "DBClusterMembers[].DBInstanceIdentifier", Kind: Slug, List: true, Ref: "db_instance", Default: true},
			{Name: "security_group_ids", Path: "VpcSecurityGroups[].VpcSecurityGroupId", Kind: ID, List: true, Ref: "security_group"},
		},
	},
	{
		// The API hides every key type except RSA 1024 and 2048 unless asked.
		// Steampipe needs acm:DescribeCertificate for the dates, so SQL is not
		// offered.
		Service: "acm", Command: "list-certificates", Node: "certificate", Items: "CertificateSummaryList",
		Extra: []string{"--includes", "keyTypes=RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1"},
		Owner: "CertificateArn", Action: "acm:ListCertificates",
		Fields: []Field{
			{Name: "certificate_arn", Path: "CertificateArn", Kind: ARN, Default: true},
			{Name: "domain_name", Path: "DomainName", Kind: Domain, Default: true},
			{Name: "status", Path: "Status", Kind: Slug, Default: true, Enum: certStates},
			{Name: "not_after", Path: "NotAfter", Kind: Time, Default: true},
			{Name: "in_use", Path: "InUse", Kind: Bool, Default: true},
			{Name: "type", Path: "Type", Kind: Slug, Enum: certTypes},
			{Name: "key_algorithm", Path: "KeyAlgorithm", Kind: Slug},
			{Name: "renewal_eligibility", Path: "RenewalEligibility", Kind: Slug},
		},
	},
	{
		// describe-clusters without names answers for a cluster called default.
		Service: "ecs", Command: "describe-clusters", Node: "ecs_cluster", Items: "clusters",
		Owner: "clusterArn", Action: "ecs:DescribeClusters", Unpaged: true,
		Steps: []Step{{Command: "list-clusters", Items: "clusterArns[]", Flag: "--clusters", Batch: 100, ARN: true, Action: "ecs:ListClusters"}},
		Fields: []Field{
			{Name: "name", Path: "clusterArn", Kind: ARNName, Default: true},
			{Name: "status", Path: "status", Kind: Slug, Default: true},
			{Name: "active_services_count", Path: "activeServicesCount", Kind: Number, Default: true, Volatile: true},
			{Name: "running_tasks_count", Path: "runningTasksCount", Kind: Number, Default: true, Volatile: true},
			{Name: "pending_tasks_count", Path: "pendingTasksCount", Kind: Number, Volatile: true},
			{Name: "registered_container_instances_count", Path: "registeredContainerInstancesCount", Kind: Number, Volatile: true},
		},
	},
	{
		// Task definitions hold environment variables. Only the name is read.
		Service: "ecs", Command: "describe-services", Node: "ecs_service", Items: "services",
		Owner: "serviceArn", Action: "ecs:DescribeServices", Unpaged: true,
		Steps: []Step{
			{Command: "list-clusters", Items: "clusterArns[]", Flag: "--cluster", ARN: true, Action: "ecs:ListClusters"},
			{Command: "list-services", Items: "serviceArns[]", Flag: "--services", Batch: 10, ARN: true, Action: "ecs:ListServices"},
		},
		Fields: []Field{
			{Name: "name", Path: "serviceArn", Kind: ARNName, Default: true},
			{Name: "status", Path: "status", Kind: Slug, Default: true},
			{Name: "desired_count", Path: "desiredCount", Kind: Number, Default: true},
			{Name: "running_count", Path: "runningCount", Kind: Number, Default: true, Volatile: true},
			{Name: "launch_type", Path: "launchType", Kind: Slug, Default: true},
			{Name: "scheduling_strategy", Path: "schedulingStrategy", Kind: Slug},
			{Name: "task_definition", Path: "taskDefinition", Kind: ARN},
			{Name: "created_at", Path: "createdAt", Kind: Time},
			{Name: "assign_public_ip", Path: "networkConfiguration.awsvpcConfiguration.assignPublicIp", Kind: Slug},
			{Name: "cluster_name", Path: "clusterArn", Kind: ARNName, Ref: "ecs_cluster"},
			{Name: "subnet_ids", Path: "networkConfiguration.awsvpcConfiguration.subnets[]", Kind: ID, List: true, Ref: "subnet"},
			{Name: "security_group_ids", Path: "networkConfiguration.awsvpcConfiguration.securityGroups[]", Kind: ID, List: true, Ref: "security_group"},
			{Name: "target_group_names", Path: "loadBalancers[].targetGroupArn", Kind: ELBName, List: true, Ref: "target_group"},
		},
	},
	{
		Service: "eks", Command: "describe-cluster", Node: "eks_cluster", Items: "[cluster]",
		Owner: "arn", Action: "eks:DescribeCluster", Unpaged: true,
		Steps: []Step{{Command: "list-clusters", Items: "clusters[]", Flag: "--name", Action: "eks:ListClusters"}},
		Fields: []Field{
			{Name: "name", Path: "name", Kind: Slug, Default: true},
			{Name: "status", Path: "status", Kind: Slug, Default: true},
			{Name: "version", Path: "version", Kind: Slug, Default: true},
			{Name: "endpoint_public_access", Path: "resourcesVpcConfig.endpointPublicAccess", Kind: Bool, Default: true},
			{Name: "endpoint_open_to_world", Path: "resourcesVpcConfig.endpointPublicAccess&&(contains(not_null(resourcesVpcConfig.publicAccessCidrs,`[]`),'0.0.0.0/0')||contains(not_null(resourcesVpcConfig.publicAccessCidrs,`[]`),'::/0'))", Kind: Bool, Default: true},
			{Name: "endpoint_private_access", Path: "resourcesVpcConfig.endpointPrivateAccess", Kind: Bool},
			{Name: "created_at", Path: "createdAt", Kind: Time},
			{Name: "role_name", Path: "roleArn", Kind: IAMName, Ref: "role"},
			{Name: "vpc_id", Path: "resourcesVpcConfig.vpcId", Kind: ID, Ref: "vpc"},
			{Name: "subnet_ids", Path: "resourcesVpcConfig.subnetIds[]", Kind: ID, List: true, Ref: "subnet"},
			{Name: "security_group_ids", Path: "[resourcesVpcConfig.securityGroupIds,[resourcesVpcConfig.clusterSecurityGroupId]][] | [?@]", Kind: ID, List: true, Ref: "security_group"},
		},
	},
	{
		Service: "eks", Command: "describe-nodegroup", Node: "eks_nodegroup", Items: "[nodegroup]",
		Owner: "nodegroupArn", Action: "eks:DescribeNodegroup", Unpaged: true,
		Steps: []Step{
			{Command: "list-clusters", Items: "clusters[]", Flag: "--cluster-name", Action: "eks:ListClusters"},
			{Command: "list-nodegroups", Items: "nodegroups[]", Flag: "--nodegroup-name", Action: "eks:ListNodegroups"},
		},
		Fields: []Field{
			{Name: "name", Path: "nodegroupArn", Kind: ARNName, Default: true},
			{Name: "status", Path: "status", Kind: Slug, Default: true},
			{Name: "version", Path: "version", Kind: Slug, Default: true},
			{Name: "capacity_type", Path: "capacityType", Kind: Slug, Default: true},
			{Name: "desired_size", Path: "scalingConfig.desiredSize", Kind: Number, Default: true},
			{Name: "min_size", Path: "scalingConfig.minSize", Kind: Number},
			{Name: "max_size", Path: "scalingConfig.maxSize", Kind: Number},
			{Name: "instance_types", Path: "instanceTypes[]", Kind: Slug, List: true},
			{Name: "created_at", Path: "createdAt", Kind: Time},
			{Name: "cluster_name", Path: "clusterName", Kind: Slug, Ref: "eks_cluster"},
			{Name: "role_name", Path: "nodeRole", Kind: IAMName, Ref: "role"},
			{Name: "subnet_ids", Path: "subnets[]", Kind: ID, List: true, Ref: "subnet"},
			{Name: "auto_scaling_group_names", Path: "resources.autoScalingGroups[].name", Kind: Text, List: true, Ref: "auto_scaling_group"},
		},
	},
	{
		// One of the two ways a pod gets an IAM role. The other is an
		// annotation in the cluster. Only read for a cluster that is linked to
		// its target, so it has no references of its own.
		Service: "eks", Command: "describe-pod-identity-association", Node: "pod_identity", Items: "[association]",
		Owner: "associationArn", Action: "eks:DescribePodIdentityAssociation", Unpaged: true, OnRequest: true, Optional: true,
		Steps: []Step{
			{Command: "list-clusters", Items: "clusters[]", Flag: "--cluster-name", Action: "eks:ListClusters"},
			{Command: "list-pod-identity-associations", Items: "associations[].associationId", Flag: "--association-id", Action: "eks:ListPodIdentityAssociations"},
		},
		Fields: []Field{
			{Name: "association_id", Path: "associationId", Kind: Slug, Default: true},
			{Name: "cluster_name", Path: "clusterName", Kind: Slug, Default: true},
			{Name: "namespace", Path: "namespace", Kind: Slug, Default: true},
			{Name: "service_account", Path: "serviceAccount", Kind: Slug, Default: true},
			{Name: "role_name", Path: "roleArn", Kind: IAMName, Default: true},
			{Name: "target_role_arn", Path: "targetRoleArn", Kind: ARN},
		},
	},
	{
		// Add-ons that EKS manages. One that was installed by hand is unknown
		// to EKS. No references, so that trace does not need the permission.
		Service: "eks", Command: "describe-addon", Node: "eks_addon", Items: "[addon]",
		Owner: "addonArn", Action: "eks:DescribeAddon", Unpaged: true, OnRequest: true,
		Steps: []Step{
			{Command: "list-clusters", Items: "clusters[]", Flag: "--cluster-name", Action: "eks:ListClusters"},
			{Command: "list-addons", Items: "addons[]", Flag: "--addon-name", Action: "eks:ListAddons"},
		},
		Fields: []Field{
			{Name: "name", Path: "addonArn", Kind: ARNName, Default: true},
			{Name: "cluster_name", Path: "clusterName", Kind: Slug},
			{Name: "addon_name", Path: "addonName", Kind: Slug},
			{Name: "version", Path: "addonVersion", Kind: Slug, Default: true},
			{Name: "status", Path: "status", Kind: Slug, Default: true},
			{Name: "health_issues", Path: "health.issues[].code", Kind: Slug, List: true, Default: true},
			{Name: "role_name", Path: "serviceAccountRoleArn", Kind: IAMName},
			{Name: "created_at", Path: "createdAt", Kind: Time},
			{Name: "modified_at", Path: "modifiedAt", Kind: Time},
		},
	},
	{
		// What EKS checked by itself about an upgrade and the configuration.
		Service: "eks", Command: "list-insights", Node: "eks_insight", Items: "insights",
		Action: "eks:ListInsights", OnRequest: true,
		Steps: []Step{{Command: "list-clusters", Items: "clusters[]", Flag: "--cluster-name", Action: "eks:ListClusters"}},
		Fields: []Field{
			{Name: "id", Path: "id", Kind: Slug, Default: true},
			{Name: "cluster_name", Arg: "--cluster-name", Kind: Slug, Default: true},
			{Name: "name", Path: "name", Kind: Text, Default: true},
			{Name: "category", Path: "category", Kind: Slug, Default: true},
			{Name: "status", Path: "insightStatus.status", Kind: Slug, Default: true, Enum: []string{"PASSING", "WARNING", "ERROR", "UNKNOWN"}},
			{Name: "kubernetes_version", Path: "kubernetesVersion", Kind: Slug, Default: true},
			{Name: "checked_at", Path: "lastRefreshTime", Kind: Time},
			{Name: "changed_at", Path: "lastTransitionTime", Kind: Time},
		},
	},
	{
		// What stands behind the ones that do not pass. EKS lists every API that
		// goes away. Only those that a client asked for are kept.
		Service: "eks", Command: "describe-insight", Node: "eks_insight_detail", Items: "[insight]",
		Action: "eks:DescribeInsight", Unpaged: true, OnRequest: true,
		Steps: []Step{
			{Command: "list-clusters", Items: "clusters[]", Flag: "--cluster-name", Action: "eks:ListClusters"},
			{Command: "list-insights", Items: "insights[?insightStatus.status!='PASSING'].id", Flag: "--id", Action: "eks:ListInsights"},
		},
		Fields: []Field{
			{Name: "id", Path: "id", Kind: Slug, Default: true},
			{Name: "cluster_name", Arg: "--cluster-name", Kind: Slug},
			{Name: "apis", Path: "categorySpecificSummary.deprecationDetails[?clientStats[0]].usage", Kind: APIPath, List: true, Default: true},
			{Name: "replaced_with", Path: "categorySpecificSummary.deprecationDetails[?clientStats[0]].replacedWith", Kind: APIPath, List: true, Default: true},
			{Name: "removed_in", Path: "categorySpecificSummary.deprecationDetails[?clientStats[0]].stopServingVersion", Kind: Slug, List: true, Default: true},
			{Name: "objects", Path: "resources[].kubernetesResourceUri", Kind: APIPath, List: true, Default: true},
			{Name: "addons", Path: "categorySpecificSummary.addonCompatibilityDetails[].name", Kind: Slug, List: true},
		},
	},
	{
		// What AWS supports, the same for every account.
		Service: "eks", Command: "describe-cluster-versions", Node: "eks_version", Items: "clusterVersions",
		Extra: []string{"--include-all"}, Action: "eks:DescribeClusterVersions", OnRequest: true,
		Fields: []Field{
			{Name: "version", Path: "clusterVersion", Kind: Slug, Default: true},
			{Name: "status", Path: "versionStatus", Kind: Slug, Default: true},
			{Name: "standard_support_ends", Path: "endOfStandardSupportDate", Kind: Time, Default: true},
			{Name: "extended_support_ends", Path: "endOfExtendedSupportDate", Kind: Time, Default: true},
		},
	},
	{
		// The response names no account. The identity check before the read is
		// what ties it to the target.
		Service: "s3api", Command: "list-buckets", Node: "bucket", PageSize: 1000, Items: "Buckets",
		Extra: []string{"--bucket-region", "{region}"}, Action: "s3:ListAllMyBuckets",
		Fields: []Field{
			{Name: "name", Path: "Name", Kind: Slug, Default: true},
			{Name: "creation_date", Path: "CreationDate", Kind: Time, Default: true},
			{Name: "region", Path: "BucketRegion", Kind: Slug, Default: true},
		},
	},
	{
		// The account settings include what the organization enforces.
		Service: "s3control", Command: "get-public-access-block", Node: "account_access_block", Items: "[PublicAccessBlockConfiguration]",
		Extra: []string{"--account-id", "{account}"}, Action: "s3:GetAccountPublicAccessBlock", Unpaged: true, Unset: true,
		Fields: accessBlock(Field{Name: "account_id", Arg: "--account-id", Kind: Account, Default: true}),
	},
	{
		Service: "s3api", Command: "get-public-access-block", Node: "bucket_access_block", Items: "[PublicAccessBlockConfiguration]",
		Steps: buckets, Action: "s3:GetBucketPublicAccessBlock", Unpaged: true, Unset: true, OnRequest: true,
		Fields: accessBlock(bucketName),
	},
	{
		Service: "s3api", Command: "get-bucket-policy-status", Node: "bucket_policy_status", Items: "[PolicyStatus]",
		Steps: buckets, Action: "s3:GetBucketPolicyStatus", Unpaged: true, Unset: true, OnRequest: true,
		Fields: []Field{bucketName, {Name: "is_public", Path: "IsPublic", Kind: Bool, Default: true}},
	},
	{
		// Who owns the bucket and which accounts hold grants is not reported.
		Service: "s3api", Command: "get-bucket-acl", Node: "bucket_acl", Items: "[@]",
		Steps: buckets, Action: "s3:GetBucketAcl", Unpaged: true, OnRequest: true,
		Fields: []Field{bucketName,
			{Name: "everyone_permissions", Path: "Grants[?" + everyone + "].Permission", Kind: Slug, List: true, Default: true},
			{Name: "any_aws_account_permissions", Path: "Grants[?" + anyone + "].Permission", Kind: Slug, List: true, Default: true}},
	},
	{
		// The URL itself is not reported.
		Service: "lambda", Command: "list-function-url-configs", Node: "function_url", Items: "FunctionUrlConfigs", PageSize: 50,
		Steps: []Step{{Command: "list-functions", Items: "Functions[].FunctionName", Flag: "--function-name", Action: "lambda:ListFunctions"}},
		Owner: "FunctionArn", Action: "lambda:ListFunctionUrlConfigs", OnRequest: true,
		Fields: []Field{
			{Name: "function_arn", Path: "FunctionArn", Kind: ARN, Default: true},
			{Name: "auth_type", Path: "AuthType", Kind: Slug, Default: true, Enum: []string{"NONE", "AWS_IAM"}},
			{Name: "creation_time", Path: "CreationTime", Kind: Time, Default: true},
		},
	},
	{
		// Only manual snapshots can be shared.
		Service: "rds", Command: "describe-db-snapshot-attributes", Node: "db_snapshot", Items: "[DBSnapshotAttributesResult]",
		Steps: []Step{{Command: "describe-db-snapshots", Extra: []string{"--snapshot-type", "manual"}, Items: "DBSnapshots[].DBSnapshotIdentifier",
			Flag: "--db-snapshot-identifier", Action: "rds:DescribeDBSnapshots"}},
		Action: "rds:DescribeDBSnapshotAttributes", Unpaged: true, OnRequest: true,
		Fields: sharing("db_snapshot_identifier", "DBSnapshotIdentifier", "DBSnapshotAttributes"),
	},
	{
		Service: "rds", Command: "describe-db-cluster-snapshot-attributes", Node: "db_cluster_snapshot", Items: "[DBClusterSnapshotAttributesResult]",
		Steps: []Step{{Command: "describe-db-cluster-snapshots", Extra: []string{"--snapshot-type", "manual"}, Items: "DBClusterSnapshots[].DBClusterSnapshotIdentifier",
			Flag: "--db-cluster-snapshot-identifier", Action: "rds:DescribeDBClusterSnapshots"}},
		Action: "rds:DescribeDBClusterSnapshotAttributes", Unpaged: true, OnRequest: true,
		Fields: sharing("db_cluster_snapshot_identifier", "DBClusterSnapshotIdentifier", "DBClusterSnapshotAttributes"),
	},
	{
		Service: "accessanalyzer", Command: "list-analyzers", Node: "analyzer", Items: "analyzers",
		Owner: "arn", Action: "access-analyzer:ListAnalyzers",
		Fields: []Field{
			{Name: "name", Path: "name", Kind: Slug, Default: true},
			{Name: "type", Path: "type", Kind: Slug, Default: true},
			{Name: "status", Path: "status", Kind: Slug, Default: true},
			{Name: "created_at", Path: "createdAt", Kind: Time},
		},
	},
	{
		// Findings about resource policies, from the analyzers that watch this
		// account. The conditions and the outside principal are not reported.
		Service: "accessanalyzer", Command: "list-findings", Node: "access_finding", Items: "findings",
		Steps: []Step{{Command: "list-analyzers", Items: "analyzers[?type=='ACCOUNT'&&status=='ACTIVE'].arn",
			Flag: "--analyzer-arn", ARN: true, Action: "access-analyzer:ListAnalyzers"}},
		Extra: []string{"--filter", `{"status":{"eq":["ACTIVE"]}}`}, Owner: "resourceOwnerAccount", Action: "access-analyzer:ListFindings",
		Fields: []Field{
			{Name: "finding_id", Path: "id", Kind: Slug, Default: true},
			{Name: "resource", Path: "resource", Kind: ARN, Default: true},
			{Name: "resource_type", Path: "resourceType", Kind: Text, Default: true},
			{Name: "is_public", Path: "isPublic", Kind: Bool, Default: true},
			{Name: "created_at", Path: "createdAt", Kind: Time},
		},
	},
	{
		Service: "ecr", Command: "describe-repositories", Node: "ecr_repository", Items: "repositories",
		Owner: "registryId", Action: "ecr:DescribeRepositories",
		Fields: []Field{
			{Name: "repository_name", Path: "repositoryName", Kind: Slug, Default: true},
			{Name: "repository_uri", Path: "repositoryUri", Kind: Label},
			{Name: "image_tag_mutability", Path: "imageTagMutability", Kind: Slug, Default: true},
			{Name: "scan_on_push", Path: "imageScanningConfiguration.scanOnPush", Kind: Bool},
			{Name: "encryption_type", Path: "encryptionConfiguration.encryptionType", Kind: Slug},
			{Name: "created_at", Path: "createdAt", Kind: Time, Default: true},
		},
	},
	{
		// The scan status and the counts are those of basic scanning. ECR leaves
		// them out when Amazon Inspector scans the repository.
		Service: "ecr", Command: "describe-images", Node: "ecr_image", Items: "imageDetails", OnRequest: true,
		Steps: []Step{{Command: "describe-repositories", Items: "repositories[].repositoryName", Flag: "--repository-name", Action: "ecr:DescribeRepositories"}},
		Owner: "registryId", Action: "ecr:DescribeImages",
		Fields: []Field{
			{Name: "image_digest", Path: "imageDigest", Kind: Label, Default: true},
			{Name: "repository_name", Path: "repositoryName", Kind: Slug, Default: true},
			{Name: "image_tags", Path: "imageTags", Kind: Label, List: true, Default: true},
			{Name: "pushed_at", Path: "imagePushedAt", Kind: Time, Default: true},
			{Name: "last_pulled_at", Path: "lastRecordedPullTime", Kind: Time, Volatile: true},
			{Name: "size_bytes", Path: "imageSizeInBytes", Kind: Number},
			{Name: "media_type", Path: "imageManifestMediaType", Kind: Label},
			{Name: "artifact_media_type", Path: "artifactMediaType", Kind: Label},
			{Name: "image_status", Path: "imageStatus", Kind: Slug},
			{Name: "scan_status", Path: "imageScanStatus.status", Kind: Slug},
			{Name: "scanned_at", Path: "imageScanFindingsSummary.imageScanCompletedAt", Kind: Time},
			{Name: "critical", Path: "imageScanFindingsSummary.findingSeverityCounts.CRITICAL", Kind: Number},
			{Name: "high", Path: "imageScanFindingsSummary.findingSeverityCounts.HIGH", Kind: Number},
			{Name: "medium", Path: "imageScanFindingsSummary.findingSeverityCounts.MEDIUM", Kind: Number},
			{Name: "low", Path: "imageScanFindingsSummary.findingSeverityCounts.LOW", Kind: Number},
			{Name: "informational", Path: "imageScanFindingsSummary.findingSeverityCounts.INFORMATIONAL", Kind: Number},
			{Name: "undefined", Path: "imageScanFindingsSummary.findingSeverityCounts.UNDEFINED", Kind: Number},
		},
	},
	{
		// The raw response carries environment variables. They have no Field.
		Service: "lambda", Command: "list-functions", Node: "function", Items: "Functions",
		Owner: "FunctionArn", Table: "aws_lambda_function", Action: "lambda:ListFunctions",
		Fields: []Field{
			{Name: "name", Path: "FunctionName", SQL: "name", Kind: Slug, Default: true},
			{Name: "runtime", Path: "Runtime", SQL: "runtime", Kind: Slug, Default: true},
			{Name: "last_modified", Path: "LastModified", SQL: "last_modified", Kind: Time, Default: true},
			{Name: "package_type", Path: "PackageType", SQL: "package_type", Kind: Slug},
			{Name: "memory_size", Path: "MemorySize", SQL: "memory_size", Kind: Number},
			{Name: "timeout", Path: "Timeout", SQL: "timeout::int", Kind: Number},
			{Name: "role_name", Path: "Role", Kind: IAMName, Ref: "role"},
			{Name: "vpc_id", Path: "VpcConfig.VpcId", SQL: "vpc_id", Kind: ID, Ref: "vpc"},
			{Name: "subnet_ids", Path: "VpcConfig.SubnetIds[]", Kind: ID, List: true, Ref: "subnet"},
			{Name: "security_group_ids", Path: "VpcConfig.SecurityGroupIds[]", Kind: ID, List: true, Ref: "security_group"},
		},
	},
	{
		// DescribeAlarms mixes three alarm kinds in one page. Only metric alarms
		// are requested so the source limit counts what is actually shown.
		Service: "cloudwatch", Command: "describe-alarms", Node: "alarm", Items: "MetricAlarms",
		Extra: []string{"--alarm-types", "MetricAlarm"},
		Owner: "AlarmArn", Table: "aws_cloudwatch_alarm", Action: "cloudwatch:DescribeAlarms",
		Fields: []Field{
			{Name: "name", Path: "AlarmName", SQL: "name", Kind: Text, Default: true},
			{Name: "state_value", Path: "StateValue", SQL: "state_value", Kind: Slug, Default: true, Enum: alarmStates},
			{Name: "namespace", Path: "Namespace", SQL: "namespace", Kind: Text, Default: true},
			{Name: "metric_name", Path: "MetricName", SQL: "metric_name", Kind: Text, Default: true},
			{Name: "state_updated_timestamp", Path: "StateUpdatedTimestamp", SQL: "state_updated_timestamp", Kind: Time, Volatile: true},
			{Name: "actions_enabled", Path: "ActionsEnabled", SQL: "actions_enabled", Kind: Bool},
		},
	},
	{
		// The answer holds the text of every policy. Only names leave, and
		// whether a policy allows everything. AWS managed policies would add
		// ten seconds, so the one that allows everything is named here.
		Service: "iam", Command: "get-account-authorization-details", Node: "role", PageSize: 1000, Items: "RoleDetailList",
		Extra: []string{"--filter", "Role", "LocalManagedPolicy"}, Owner: "Arn",
		Action: "iam:GetAccountAuthorizationDetails", OnRequest: true, Optional: true, Global: true,
		Fields: []Field{
			{Name: "role_name", Path: "Arn", Kind: IAMName, Default: true},
			{Name: "policy_names", Path: "AttachedManagedPolicies[].PolicyArn", Kind: IAMName, List: true, Default: true},
			{Name: "full_access_policies", Path: "AttachedManagedPolicies[].PolicyArn", Kind: IAMName, List: true, Default: true,
				Among: "[Policies[?length(PolicyVersionList[?IsDefaultVersion].Document" + allowsAll + ")>`0`].Arn, " +
					"`[\"arn:aws:iam::aws:policy/AdministratorAccess\",\"arn:aws-cn:iam::aws:policy/AdministratorAccess\",\"arn:aws-us-gov:iam::aws:policy/AdministratorAccess\"]`][]"},
			{Name: "full_access_inline", Path: "length(not_null(RolePolicyList,`[]`)[].PolicyDocument" + allowsAll + ")>`0`", Kind: Bool, Default: true},
			{Name: "permissions_boundary", Path: "PermissionsBoundary!=`null`", Kind: Bool, Default: true},
			{Name: "last_used", Path: "RoleLastUsed.LastUsedDate", Kind: Time, Default: true, Volatile: true},
			{Name: "create_date", Path: "CreateDate", Kind: Time},
			{Name: "instance_profile_arns", Path: "InstanceProfileList[].Arn", Kind: ARN, List: true},
		},
	},
	{
		// AWS judges the use from metrics, once a day. The saving is an
		// estimate at list price. The AWS CLI does not page this one.
		Service: "compute-optimizer", Command: "get-idle-recommendations", Node: "idle_resource", Items: "idleRecommendations",
		Extra: []string{"--max-results", "100"}, Owner: "accountId", Unpaged: true, More: "nextToken!=`null`",
		Action: "compute-optimizer:GetIdleRecommendations", OnRequest: true, Optional: true,
		Fields: []Field{
			{Name: "resource_arn", Path: "resourceArn", Kind: ARN, Default: true},
			{Name: "resource_type", Path: "resourceType", Kind: Slug, Default: true},
			{Name: "finding", Path: "finding", Kind: Slug, Default: true},
			{Name: "look_back_days", Path: "lookBackPeriodInDays", Kind: Amount, Default: true},
			{Name: "monthly_savings_usd", Path: "savingsOpportunity.[estimatedMonthlySavings][] | [?currency=='USD'].value | [0]", Kind: Amount, Default: true, Volatile: true},
			{Name: "refreshed_at", Path: "lastRefreshTimestamp", Kind: Time, Volatile: true},
		},
	},
}
