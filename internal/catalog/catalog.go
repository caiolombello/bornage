// Package catalog is the single source of truth for what bornage may read.
// Allowed operations, projected fields, response validation, SQL columns,
// graph references and the generated IAM policy all derive from it.
package catalog

import "strings"

// Field is one value bornage is willing to return. Anything a service sends
// that has no Field here is dropped before it reaches bornage's output.
type Field struct {
	Name    string   // canonical name, matching the Steampipe column when one exists
	Path    string   // JMESPath relative to one item
	SQL     string   // SQL expression, empty when the field is AWS CLI only
	Kind    Kind     // validation rule applied to every value
	List    bool     // the value is a list of Kind
	Ref     string   // node type this value points at
	Default bool     // returned when no fields are requested
	Enum    []string // accepted filter values, checked before anything runs
}

// Op is one read-only AWS CLI operation.
type Op struct {
	Service string
	Command string
	Node    string   // node type of each item
	Items   string   // JMESPath of the item list
	Group   string   // optional parent list when ownership sits on the parent
	Owner   string   // JMESPath of an account ID or ARN that must match the target
	Extra   []string // fixed additional arguments
	// NativePageSize marks an API parameter called PageSize. The AWS CLI then
	// takes --page-size as manual paging, which rules out --max-items.
	NativePageSize bool
	Table          string  // Steampipe table, empty when not available through SQL
	Action         string  // IAM action required
	Fields         []Field // Fields[0] is the item key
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
)

func name() Field {
	return Field{Name: "name", Path: nameTag, SQL: "tags ->> 'Name'", Kind: Text}
}

// Ops is ordered for display. Adding an entry widens what an agent can read,
// so treat a change here as a security change.
var Ops = []Op{
	{
		Service: "ec2", Command: "describe-instances", Node: "instance",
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
			{Name: "iam_instance_profile_arn", Path: "IamInstanceProfile.Arn", SQL: "iam_instance_profile_arn", Kind: ARN},
			{Name: "subnet_id", Path: "SubnetId", SQL: "subnet_id", Kind: ID, Ref: "subnet"},
			{Name: "vpc_id", Path: "VpcId", SQL: "vpc_id", Kind: ID, Ref: "vpc"},
			{Name: "security_group_ids", Path: "SecurityGroups[].GroupId", Kind: ID, List: true, Ref: "security_group"},
		},
	},
	{
		Service: "ec2", Command: "describe-volumes", Node: "volume", Items: "Volumes",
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
		Service: "ec2", Command: "describe-security-groups", Node: "security_group", Items: "SecurityGroups",
		Table: "aws_vpc_security_group", Action: "ec2:DescribeSecurityGroups",
		Fields: []Field{
			{Name: "group_id", Path: "GroupId", SQL: "group_id", Kind: ID, Default: true},
			{Name: "group_name", Path: "GroupName", SQL: "group_name", Kind: Text, Default: true},
			{Name: "vpc_id", Path: "VpcId", SQL: "vpc_id", Kind: ID, Ref: "vpc", Default: true},
			{Name: "owner_id", Path: "OwnerId", SQL: "owner_id", Kind: Account},
			{Name: "world_open_rules", Path: "length(not_null(IpPermissions,`[]`)[?IpRanges[?CidrIp=='0.0.0.0/0'] || Ipv6Ranges[?CidrIpv6=='::/0']])", Kind: Number, Default: true},
			{Name: "ingress_group_ids", Path: "IpPermissions[].UserIdGroupPairs[].GroupId", Kind: ID, List: true, Ref: "security_group"},
		},
	},
	{
		Service: "ec2", Command: "describe-network-interfaces", Node: "network_interface", Items: "NetworkInterfaces",
		Table: "aws_ec2_network_interface", Action: "ec2:DescribeNetworkInterfaces",
		Fields: []Field{
			{Name: "network_interface_id", Path: "NetworkInterfaceId", SQL: "network_interface_id", Kind: ID, Default: true},
			{Name: "status", Path: "Status", SQL: "status", Kind: Slug, Default: true},
			{Name: "interface_type", Path: "InterfaceType", SQL: "interface_type", Kind: Slug, Default: true},
			{Name: "private_ip_address", Path: "PrivateIpAddress", SQL: "host(private_ip_address)", Kind: IP},
			{Name: "owner_id", Path: "OwnerId", SQL: "owner_id", Kind: Account},
			{Name: "subnet_id", Path: "SubnetId", SQL: "subnet_id", Kind: ID, Ref: "subnet"},
			{Name: "vpc_id", Path: "VpcId", SQL: "vpc_id", Kind: ID, Ref: "vpc"},
			{Name: "attached_instance_id", Path: "Attachment.InstanceId", SQL: "attached_instance_id", Kind: ID, Ref: "instance"},
			{Name: "security_group_ids", Path: "Groups[].GroupId", Kind: ID, List: true, Ref: "security_group"},
		},
	},
	{
		Service: "ec2", Command: "describe-subnets", Node: "subnet", Items: "Subnets",
		Table: "aws_vpc_subnet", Action: "ec2:DescribeSubnets",
		Fields: []Field{
			{Name: "subnet_id", Path: "SubnetId", SQL: "subnet_id", Kind: ID, Default: true},
			{Name: "vpc_id", Path: "VpcId", SQL: "vpc_id", Kind: ID, Ref: "vpc", Default: true},
			{Name: "availability_zone", Path: "AvailabilityZone", SQL: "availability_zone", Kind: Slug, Default: true},
			{Name: "available_ip_address_count", Path: "AvailableIpAddressCount", SQL: "available_ip_address_count", Kind: Number, Default: true},
			name(),
			{Name: "cidr_block", Path: "CidrBlock", SQL: "cidr_block::text", Kind: CIDR},
			{Name: "map_public_ip_on_launch", Path: "MapPublicIpOnLaunch", SQL: "map_public_ip_on_launch", Kind: Bool},
			{Name: "owner_id", Path: "OwnerId", SQL: "owner_id", Kind: Account},
		},
	},
	{
		Service: "ec2", Command: "describe-vpcs", Node: "vpc", Items: "Vpcs",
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
		// Steampipe splits load balancers across tables, so SQL is not offered.
		Service: "elbv2", Command: "describe-load-balancers", Node: "load_balancer", Items: "LoadBalancers",
		Owner: "LoadBalancerArn", Action: "elasticloadbalancing:DescribeLoadBalancers", NativePageSize: true,
		Fields: []Field{
			{Name: "name", Path: "LoadBalancerName", Kind: Slug, Default: true},
			{Name: "type", Path: "Type", Kind: Slug, Default: true},
			{Name: "scheme", Path: "Scheme", Kind: Slug, Default: true},
			{Name: "state_code", Path: "State.Code", Kind: Slug, Default: true},
			{Name: "created_time", Path: "CreatedTime", Kind: Time},
			{Name: "vpc_id", Path: "VpcId", Kind: ID, Ref: "vpc"},
			{Name: "subnet_ids", Path: "AvailabilityZones[].SubnetId", Kind: ID, List: true, Ref: "subnet"},
			{Name: "security_group_ids", Path: "SecurityGroups[]", Kind: ID, List: true, Ref: "security_group"},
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
			{Name: "state_updated_timestamp", Path: "StateUpdatedTimestamp", SQL: "state_updated_timestamp", Kind: Time},
			{Name: "actions_enabled", Path: "ActionsEnabled", SQL: "actions_enabled", Kind: Bool},
		},
	},
}
