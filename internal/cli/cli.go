// Package cli maps commands and flags to the engine.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/engine"
	"github.com/caiolombello/bornage/internal/mcpserver"
	"github.com/caiolombello/bornage/internal/report"
	"github.com/caiolombello/bornage/schema"
)

// version is set by release builds.
var version = ""

// Version reports the release version or the module version of a source build.
func Version() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return "dev"
}

var (
	errUsage  = errors.New("invalid arguments, see: bornage --help")
	errOutput = errors.New("cannot write output")

	errSaved      = errors.New("the file already exists, left unchanged")
	errNoSave     = errors.New("cannot write the file")
	errNoSnapshot = errors.New("cannot open the file")
)

// printable lists every error allowed on stderr. Anything else, including
// Cobra diagnostics that quote user input, collapses into errUsage.
var printable = []error{
	config.ErrMissing, config.ErrWritable, config.ErrInvalid, config.ErrScope, config.ErrClusters, config.ErrExists, config.ErrWrite, config.ErrProfiles, config.ErrNames, config.ErrRegion,
	engine.ErrLimits, engine.ErrOperation, engine.ErrFields, engine.ErrFilter, engine.ErrOrder, engine.ErrType, engine.ErrSQL, engine.ErrTable, engine.ErrTrace, engine.ErrAudit,
	engine.ErrSnapshot, engine.ErrSnapshotTarget, engine.ErrSnapshotScope, engine.ErrWithin, engine.ErrFindings, engine.ErrFindingsTarget, engine.ErrFindingsScope, engine.ErrFindingsTypes, engine.ErrVerify, engine.ErrInvariant, errSaved, errNoSave, errNoSnapshot,
	report.ErrOptions, report.ErrBudget, mcpserver.ErrServe, errOutput,
}

type app struct {
	run      engine.Runner
	in       io.Reader
	out      io.Writer
	terminal bool

	output  report.Options
	targets []string
	groups  []string
	named   []string // clusters
	workers int
	timeout time.Duration
	timed   []func() bool // tells for each command whether --timeout was given
	failed  bool
}

// Run executes one command. Exit codes: 0 success, 1 a check, scope or
// source failed, 2 usage or configuration error.
func Run(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) int {
	return run(ctx, args, &app{run: engine.Execute, in: in, out: out, terminal: isTerminal(out)}, stderr)
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func run(ctx context.Context, args []string, a *app, stderr io.Writer) int {
	root := a.root()
	root.SetArgs(args)
	root.SetIn(a.in)
	root.SetOut(a.out)
	root.SetErr(stderr)
	if err := root.ExecuteContext(ctx); err != nil {
		message := errUsage
		for _, known := range printable {
			if errors.Is(err, known) {
				message = known
			}
		}
		// The first two add names from the catalog or the config, never user
		// input. The third adds positions and rules, never a value.
		var name *engine.NameError
		var scope *config.ScopeError
		var broken *config.InvalidError
		if errors.As(err, &name) {
			message = name
		} else if errors.As(err, &scope) {
			message = scope
		} else if errors.As(err, &broken) {
			message = broken
		}
		fmt.Fprintln(stderr, "bornage:", message)
		return 2
	}
	if a.failed {
		return 1
	}
	return 0
}

func (a *app) emit(r report.Report, err error) error {
	if err != nil {
		return err
	}
	data, err := a.render(r)
	if err != nil {
		return err
	}
	if _, err := a.out.Write(data); err != nil {
		return errOutput
	}
	a.failed = r.Failed()
	return nil
}

func (a *app) render(r report.Report) ([]byte, error) {
	o := a.output
	if o.Format == "auto" {
		o.Format = "compact"
		if a.terminal {
			o.Format = "table"
		}
	}
	return report.Render(r, o)
}

// check rejects bad output options before any adapter starts.
func (a *app) check() error {
	o := a.output
	if o.Format == "auto" {
		o.Format = "compact"
	}
	return o.Validate()
}

func (a *app) scoped() (*engine.Engine, []config.Target, error) {
	if err := a.check(); err != nil {
		return nil, nil, err
	}
	cfg, err := config.Load(config.Path())
	if err != nil {
		return nil, nil, err
	}
	targets, err := cfg.Select(a.targets, a.groups)
	if err != nil {
		return nil, nil, err
	}
	return a.engine(cfg, "cli"), targets, nil
}

// clustered is scoped for the commands that also take clusters. Exactly one
// of the two lists comes back filled.
func (a *app) clustered() (*engine.Engine, []config.Target, []config.Cluster, error) {
	if len(a.named) == 0 {
		e, targets, err := a.scoped()
		return e, targets, nil, err
	}
	if len(a.targets)+len(a.groups) > 0 {
		return nil, nil, nil, errUsage
	}
	if err := a.check(); err != nil {
		return nil, nil, nil, err
	}
	cfg, err := config.Load(config.Path())
	if err != nil {
		return nil, nil, nil, err
	}
	clusters, err := cfg.SelectClusters(a.named)
	return a.engine(cfg, "cli"), nil, clusters, err
}

func (a *app) engine(cfg *config.Config, caller string) *engine.Engine {
	e := engine.New(cfg, a.run, caller)
	e.Workers, e.Timeout = a.workers, a.timeout
	if slices.ContainsFunc(a.timed, func(given func() bool) bool { return given() }) {
		e.ScanTimeout = a.timeout
	}
	return e
}

func (a *app) scopeFlags(cmd *cobra.Command) *cobra.Command {
	f := cmd.Flags()
	f.StringArrayVarP(&a.targets, "target", "t", nil, "configured target, repeatable")
	f.StringArrayVarP(&a.groups, "group", "g", nil, "configured group of targets, repeatable")
	return a.runFlags(cmd)
}

// clusterFlag adds clusters to a command.
func (a *app) clusterFlag(cmd *cobra.Command) *cobra.Command {
	cmd.Flags().StringArrayVarP(&a.named, "cluster", "c", nil, "configured Kubernetes cluster, repeatable")
	_ = cmd.RegisterFlagCompletionFunc("cluster", a.names(func(c *config.Config) (out []string) {
		for _, k := range c.Clusters {
			out = append(out, k.Name)
		}
		return out
	}))
	return cmd
}

func (a *app) names(pick func(*config.Config) []string) cobra.CompletionFunc {
	return func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		cfg, err := config.Load(config.Path())
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return pick(cfg), cobra.ShellCompDirectiveNoFileComp
	}
}

func (a *app) runFlags(cmd *cobra.Command) *cobra.Command {
	f := cmd.Flags()
	f.IntVar(&a.workers, "concurrency", 8, "simultaneous adapter processes, 1-8")
	f.DurationVar(&a.timeout, "timeout", 30*time.Second, "deadline for the whole command, up to 5m")
	a.timed = append(a.timed, func() bool { return f.Changed("timeout") })
	if f.Lookup("target") == nil {
		return cmd
	}
	names := a.names
	_ = cmd.RegisterFlagCompletionFunc("target", names(func(c *config.Config) (out []string) {
		for _, t := range c.Targets {
			out = append(out, t.Name)
		}
		return out
	}))
	_ = cmd.RegisterFlagCompletionFunc("group", names(func(c *config.Config) (out []string) {
		for g := range c.Groups {
			out = append(out, g)
		}
		return out
	}))
	return cmd
}

func (a *app) root() *cobra.Command {
	root := &cobra.Command{
		Use:   "bornage",
		Short: "Read-only AWS inventory with explicit scope, for terminals and agents",
		Long: `Read-only AWS inventory with explicit scope, for terminals and agents.

You name the accounts it may read. Every answer states which account and
Region it covers, how much was read and what was left out.`,
		Version: Version(), SilenceErrors: true, SilenceUsage: true,
	}
	root.SetVersionTemplate("bornage {{.Version}}\n")
	root.CompletionOptions.HiddenDefaultCmd = false
	root.SetFlagErrorFunc(func(*cobra.Command, error) error { return errUsage })
	f := root.PersistentFlags()
	f.StringVarP(&a.output.Format, "format", "o", "auto", "table, compact, json or jsonl. auto is table on a terminal, compact otherwise")
	f.IntVar(&a.output.Limit, "limit", 100, "records returned across all targets, 1-1000")
	f.IntVar(&a.output.Bytes, "bytes", 65536, "size of the whole report in bytes, up to 4194304")
	_ = root.RegisterFlagCompletionFunc("format", cobra.FixedCompletions([]string{"table", "compact", "json", "jsonl"}, cobra.ShellCompDirectiveNoFileComp))

	root.AddCommand(a.awsCmd(), a.queryCmd(), a.kubeCmd(), a.traceCmd(), a.unusedCmd(), a.exposedCmd(), a.expiringCmd(), a.vulnerableCmd(), a.outdatedCmd(), a.snapshotCmd(), a.diffCmd(), a.verifyCmd(), a.opsCmd(), a.targetCmd(), a.doctorCmd(), a.policyCmd(), a.configCmd(), a.mcpCmd(),
		&cobra.Command{Use: "schema", Short: "Print the JSON Schema of the report envelope", Args: cobra.NoArgs,
			RunE: func(*cobra.Command, []string) error { return a.write(schema.Report) }},
		&cobra.Command{Use: "version", Short: "Print the version", Args: cobra.NoArgs,
			RunE: func(*cobra.Command, []string) error { return a.write([]byte("bornage " + Version() + "\n")) }})
	return root
}

func (a *app) write(data []byte) error {
	if _, err := a.out.Write(data); err != nil {
		return errOutput
	}
	return nil
}

func (a *app) awsCmd() *cobra.Command {
	var in engine.Inventory
	cmd := &cobra.Command{
		Use:   "aws SERVICE OPERATION",
		Short: "Run one catalog operation through the AWS CLI",
		Long: `Run one catalog operation through the AWS CLI.

The identity behind each target is confirmed before anything is read.
Run "bornage ops" for the operations and "bornage ops SERVICE OPERATION" for fields.

Write each filter in single quotes, or the shell takes ! < and > for itself:
  'field=value'  equal, or a list that contains the value
  'field!=value' the opposite, which includes rows without a value
  'field='       no value, and 'field!=' any value
  'field<value'  also > <= and >=, for numbers and dates such as 2027-01-31`,
		Example: `  bornage aws -t lab-east ec2 describe-instances --where instance_state=running
  bornage aws -g sandbox ec2 describe-instances --count-by instance_type
  bornage aws -t lab-east acm list-certificates --where 'not_after<2027-01-31'
  bornage aws -t lab-east rds describe-db-instances --fields engine,publicly_accessible`,
		Args: cobra.ExactArgs(2),
		ValidArgsFunction: func(_ *cobra.Command, args []string, _ string) (out []string, _ cobra.ShellCompDirective) {
			for i := range catalog.Ops {
				op := &catalog.Ops[i]
				if len(args) == 0 {
					out = append(out, op.Service)
				} else if len(args) == 1 && args[0] == op.Service {
					out = append(out, op.Command)
				}
			}
			return out, cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			e, targets, err := a.scoped()
			if err != nil {
				return err
			}
			in.Operation = strings.Join(args, " ")
			return a.emit(e.Inventory(cmd.Context(), targets, in))
		},
	}
	a.inventoryFlags(cmd, &in)
	return a.scopeFlags(cmd)
}

func (a *app) queryCmd() *cobra.Command {
	return a.scopeFlags(&cobra.Command{
		Use:   "query SQL",
		Short: "Run a constrained SELECT through Steampipe",
		Long: `Run a constrained SELECT through Steampipe.

  SELECT columns FROM table [WHERE column = literal [AND ...]] [LIMIT n]

The statement is parsed and rewritten with the target's connection, account
and Region. Tables and columns come from "bornage ops".`,
		Example: `  bornage query -t lab-east "select volume_id, size from aws_ebs_volume where encrypted = false"`,
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			e, targets, err := a.scoped()
			if err != nil {
				return err
			}
			return a.emit(e.Query(cmd.Context(), targets, args[0]))
		},
	})
}

func (a *app) kubeCmd() *cobra.Command {
	var in engine.Inventory
	cmd := &cobra.Command{
		Use:   "kube KIND",
		Short: "List one kind of object in a Kubernetes cluster through kubectl",
		Long: `List one kind of object in a Kubernetes cluster through kubectl.

Works with any cluster in the "clusters" list of the config, on EKS or not.
bornage first confirms that the context leads to the cluster with the
configured uid. It reads all namespaces, never Secrets or ConfigMaps, and
drops environment variables, arguments and commands. The current context of
kubectl is never used.

Run "bornage ops kube" for the kinds and "bornage ops kube pods" for the
fields of one. Filters work as in "bornage aws --help".

beyond_baseline names what a pod asks for that the baseline level of the Pod
Security Standards forbids. floating_images have the tag latest or none.`,
		Example: `  bornage kube -c platform pods --count-by images
  bornage kube -c platform deployments --where beyond_baseline=privileged
  bornage kube -c platform nodes --fields version,container_runtime`,
		Args: cobra.ExactArgs(1),
		ValidArgsFunction: func(_ *cobra.Command, args []string, _ string) (out []string, _ cobra.ShellCompDirective) {
			for i := range catalog.Kube {
				if len(args) == 0 {
					out = append(out, catalog.Kube[i].Command)
				}
			}
			return out, cobra.ShellCompDirectiveNoFileComp
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := a.check(); err != nil {
				return err
			}
			cfg, err := config.Load(config.Path())
			if err != nil {
				return err
			}
			clusters, err := cfg.SelectClusters(a.named)
			if err != nil {
				return err
			}
			in.Operation = "kube " + args[0]
			return a.emit(a.engine(cfg, "cli").KubeInventory(cmd.Context(), clusters, in))
		},
	}
	a.inventoryFlags(cmd, &in)
	return a.clusterFlag(a.runFlags(cmd))
}

func (a *app) inventoryFlags(cmd *cobra.Command, in *engine.Inventory) {
	f := cmd.Flags()
	f.StringSliceVar(&in.Fields, "fields", nil, `fields to return, comma separated, "*" for all`)
	f.StringArrayVarP(&in.Where, "where", "w", nil, "filter such as 'state!=in-use', repeatable, all must match")
	f.StringVar(&in.CountBy, "count-by", "", "return counts grouped by this field instead of rows")
}

func (a *app) traceCmd() *cobra.Command {
	in := engine.Trace{}
	cmd := &cobra.Command{
		Use:   "trace ID",
		Short: "Show what a resource references and what references it",
		Long: `Show what a resource references and what references it.

Reads the network, compute and database inventory of one target and follows
IDs in both directions. Each edge names the field that proves it. An absent
edge is not proof of no dependency: only catalog fields are followed.

Instances, functions and EKS lead to their IAM role. From the role back to an
instance needs an optional permission, see "bornage policy --help". A role
with the name of something else is only found as role/NAME.

"to_internet" comes first: subnet, route table, gateway and public address of
each IPv4 default route. It shows the route, not whether traffic is allowed.
At most 20 records per type are listed. Use --type to list all of one type.

With --cluster it starts inside a Kubernetes cluster and follows services,
workloads, pods, nodes and service accounts. When the config links the cluster
to a target, it goes on into AWS: to the load balancer in front, the instance
below and the IAM role of the workload.`,
		Example: `  bornage trace -t lab-east sg-0123456789abcdef0
  bornage trace -c platform deployment/shop/web
  bornage trace -t lab-east db_instance/orders --depth 1
  bornage trace -t lab-east sg-0123456789abcdef0 --type instance`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			e, targets, clusters, err := a.clustered()
			if err != nil {
				return err
			}
			in.ID = args[0]
			if len(clusters) > 0 {
				return a.emit(e.TraceCluster(cmd.Context(), clusters, in))
			}
			return a.emit(e.Trace(cmd.Context(), targets, in))
		},
	}
	cmd.Flags().IntVar(&in.Depth, "depth", 3, "hops to follow, 1-6")
	cmd.Flags().StringSliceVar(&in.Types, "type", nil, "list only this resource type, and all of it, repeatable")
	_ = cmd.RegisterFlagCompletionFunc("type", cobra.FixedCompletions(engine.ClusterTraceTypes(), cobra.ShellCompDirectiveNoFileComp))
	return a.clusterFlag(a.scopeFlags(cmd))
}

func (a *app) unusedCmd() *cobra.Command {
	return a.scopeFlags(&cobra.Command{
		Use:   "unused [TYPE]...",
		Short: "List resources that nothing in the inventory uses",
		Long: `List resources that nothing in the inventory uses.

  volume, elastic_ip   not attached or associated
  stopped_instance     its volumes and Elastic IPs still cost money
  stopped_database     its storage still does, and AWS starts it again after
                       7 days
  nat_gateway          no route table uses it
  load_balancer        no listener
  target_group         no load balancer, Auto Scaling group or ECS service
  network_interface    not attached
  internet_gateway     not attached to a VPC
  certificate          AWS reports it as not in use
  security_group       no resource or other group refers to it. Default groups
                       are left out, because AWS does not let you delete them
  idle                 AWS Compute Optimizer saw next to no use. It needs an
                       optional permission, see "bornage policy --help", and
                       its estimate is not part of the total

It does not see launch templates, other accounts or other Regions, so check
before you delete. A type is listed under "not_checked" when a read it depends
on failed or stopped early. At most 20 records per type are listed. Name a
type to list all of it.

monthly_usd is the AWS list price of the resource alone, from a table that
ships with bornage. It leaves out IOPS, throughput, traffic, discounts and tax,
and is empty when the price is not known. The total covers every match.`,
		Example: `  bornage unused -t lab-east
  bornage unused -g sandbox volume elastic_ip`,
		ValidArgs: engine.UnusedTypes(),
		Args:      cobra.ArbitraryArgs, // the engine names the valid types
		RunE: func(cmd *cobra.Command, args []string) error {
			e, targets, err := a.scoped()
			if err != nil {
				return err
			}
			return a.emit(e.Unused(cmd.Context(), targets, args))
		},
	})
}

func (a *app) exposedCmd() *cobra.Command {
	var save, since string
	cmd := &cobra.Command{
		Use:   "exposed [TYPE]...",
		Short: "List what is open to the internet or to every AWS account",
		Long: `List what is open to the internet or to every AWS account.

  bucket               public policy or access list that S3 does not block
  snapshot, image      shared with every AWS account
  db_snapshot, db_cluster_snapshot
                       the same, for manual RDS snapshots
  db_instance          publicly accessible, with a route from the internet and
                       its port open
  instance, network_interface
                       public address, route and open security group
  load_balancer, classic_load_balancer
                       internet-facing, with a listener its groups let in
  load_balancer_target instance, function or interface behind one of those
  function             function URL with auth type NONE
  eks_cluster          API endpoint that accepts every address
  resource_policy      public access found by IAM Access Analyzer, for queues,
                       topics, keys, secrets, repositories and more
  security_group       open to every address, but no public address was found
                       behind it

role and role_access tell what someone gets who takes over an instance or a
function: "full" allows every action on every resource, "full_within_boundary"
the same inside a permissions boundary, and "not_full" can still be a lot.
Empty means not known. It needs an optional permission, see "bornage policy
--help".

It describes configuration. It sends nothing to the resources, and it does not
check network ACLs, firewalls, object permissions, CloudFront or API Gateway.
What VPC Block Public Access keeps closed is left out, and the note says so.
A type is listed under "not_checked" when bornage could not see all of it, so
no records does not mean safe. At most 20 records per type are listed. Name a
type to list all of it.

--save writes everything found to a new file for your user only. --since reads
such a file and lists the differences instead: "new", "changed" and "gone".
"maybe_new" means the earlier run could not judge that type. Differences do
not change the exit code, look at "matched".

With --cluster it lists what is dangerous in a Kubernetes cluster instead:

  kube_service, kube_ingress, kube_gateway
                       open to the internet
  kube_public_workload what answers behind one of those, with what someone
                       gets who takes it over
  kube_binding         access for everyone, with or without signing in
  kube_admin           service account in use that may do everything, or read
                       every Secret
  kube_privileged_workload
                       goes beyond the baseline level of the Pod Security
                       Standards, for example with the disk of the node
  kube_floating_image  image in use with the tag latest or none
  kube_open_namespace  runs pods without any NetworkPolicy

Load balancers and IAM roles need a cluster that is linked to its target in
the config. What runs in namespaces that start with "kube-" is listed last.`,
		Example: `  bornage exposed -t lab-east
  bornage exposed -c platform
  bornage exposed -g sandbox bucket snapshot
  bornage exposed -t lab-east --save monday.json
  bornage exposed -t lab-east --since monday.json --save tuesday.json`,
		ValidArgs: append(engine.ExposedTypes(), engine.ClusterExposedTypes()...),
		Args:      cobra.ArbitraryArgs, // the engine names the valid types
		RunE: func(cmd *cobra.Command, args []string) error {
			e, targets, clusters, err := a.clustered()
			if err != nil {
				return err
			}
			if len(clusters) > 0 {
				if save != "" || since != "" {
					return engine.ErrFindingsTarget
				}
				return a.emit(e.ExposedInClusters(cmd.Context(), clusters, args))
			}
			if save == "" && since == "" {
				return a.emit(e.Exposed(cmd.Context(), targets, args))
			}
			var before *engine.Findings
			if since != "" {
				if before, err = load(a, since, engine.ReadFindings); err != nil {
					return err
				}
			}
			if save == "" {
				_, rep, err := e.ExposedSince(cmd.Context(), targets, args, before)
				return a.emit(rep, err)
			}
			file, err := create(save) // fail on a bad path before AWS is contacted
			if err != nil {
				return err
			}
			after, rep, err := e.ExposedSince(cmd.Context(), targets, args, before)
			if err == nil && after != nil && after.Encode(file) != nil {
				err = errNoSave
			}
			if file.Close() != nil && err == nil {
				err = errNoSave
			}
			if err != nil || after == nil {
				os.Remove(save) // created above, holds nothing useful
			}
			return a.emit(rep, err)
		},
	}
	cmd.Flags().StringVar(&save, "save", "", "write everything found to this new file, for one target")
	cmd.Flags().StringVar(&since, "since", "", "list what changed since this file from --save, - reads standard input")
	return a.clusterFlag(a.scopeFlags(cmd))
}

func (a *app) expiringCmd() *cobra.Command {
	within := 90
	cmd := &cobra.Command{
		Use:   "expiring [TYPE]...",
		Short: "List what ends soon or already ended, by date",
		Long: `List what ends soon or already ended, by date.

  certificate          in use, and close to its end. One that ACM renews by
                       itself is listed in its last 30 days
  eks_cluster, eks_nodegroup
                       support for its Kubernetes version
  db_cluster, db_instance
                       support for its engine version
  function             the runtime of a Lambda function

What already ended is always listed, and so is extended support, because AWS
charges for it. AWS publishes the dates of EKS and RDS through its API. Lambda
dates come from its documentation and are part of this version of bornage.
The note names versions without a known date. At most 20 records per type are
listed. Name a type to list all of it.`,
		Example: `  bornage expiring -t lab-east
  bornage expiring -g sandbox --within 180 certificate function`,
		ValidArgs: engine.ExpiringTypes(),
		Args:      cobra.ArbitraryArgs, // the engine names the valid types
		RunE: func(cmd *cobra.Command, args []string) error {
			e, targets, err := a.scoped()
			if err != nil {
				return err
			}
			return a.emit(e.Expiring(cmd.Context(), targets, args, within))
		},
	}
	cmd.Flags().IntVar(&within, "within", within, "days to look ahead, 0-3650")
	return a.scopeFlags(cmd)
}

func (a *app) vulnerableCmd() *cobra.Command {
	in := engine.Vulnerable{}
	cmd := &cobra.Command{
		Use:   "vulnerable [IMAGE|VULNERABILITY]",
		Short: "List known vulnerabilities of images in a cluster or in Amazon ECR",
		Long: `List known vulnerabilities of images in a cluster or in Amazon ECR.

With --cluster it is about the images that run there, and with --target about
every image in the private Amazon ECR registry of that account and Region.

Without a name there is one record for each image, with a status:

  vulnerable     counts of different vulnerabilities by severity. fixable says
                 how many of the critical and high ones have a fix
  none_known     it was examined, and nothing is known today
  not_verified   nobody examined it, or the answer proves nothing. "why" says
                 what is missing. This does not mean that it is clean

With an image, such as nginx:1.29, there is one record for each vulnerable
package and the version that has the fix. With a vulnerability, such as
CVE-2025-30204, there is one for each image that has it, and what uses it.
Names that Amazon Inspector or Trivy give to the same one, such as GHSA next
to CVE, count too.

The answers come from what is already there, in this order:

  trivy_operator Reports in the cluster, when the Trivy Operator runs there
  inspector      Amazon Inspector, for images in Amazon ECR of the target, or
                 of the one that the cluster is linked to in the config
  ecr_basic      basic scanning of ECR. Packages of the operating system only
  trivy          only with --scan: the Trivy on this machine, for what is left

--scan downloads each image from its registry, and a database once a day, one
to two gigabytes on disk. It installs nothing in the cluster. Private registries
need the sign-in that docker login left, or podman login on Linux, and Amazon
ECR a role that may pull. It takes up to 5 minutes, or --timeout. Run it again
to go on, because Trivy remembers what it examined. It needs Trivy 0.72 or later.
With --target it needs the name of an image, and takes the newest 20 of them.

Images in a cluster are matched by the digest that runs. When only the tag is
known, matched_by says so. An examination without findings that is older than 7
days does not count, and neither does one of an operating system without support.
Amazon Inspector lists nothing for an image without vulnerabilities, but also
for one in which it recognized nothing, and for some minutes after a push. Such
an image is "unconfirmed" until --scan.

In a registry an image for several platforms is one record for each of them. It
shows the tags of the list that it is on. "other" counts what is low or has no
severity. An untagged image is listed too, because it can still be pulled.`,
		Example: `  bornage vulnerable -c platform
  bornage vulnerable -c platform --scan
  bornage vulnerable -c platform nginx:1.29
  bornage vulnerable -t lab-east CVE-2025-30204
  bornage vulnerable -t lab-east shop/web:1.4 --scan`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			e, targets, clusters, err := a.clustered()
			if err != nil {
				return err
			}
			in.About = strings.Join(args, "")
			if len(clusters) > 0 {
				return a.emit(e.Vulnerable(cmd.Context(), clusters, in))
			}
			return a.emit(e.VulnerableInRegistry(cmd.Context(), targets, in))
		},
	}
	cmd.Flags().BoolVar(&in.Scan, "scan", false, "examine what is left with the Trivy on this machine, which downloads images")
	return a.clusterFlag(a.scopeFlags(cmd))
}

func (a *app) outdatedCmd() *cobra.Command {
	return a.scopeFlags(&cobra.Command{
		Use:   "outdated [TYPE]...",
		Short: "List what EKS warns about before an upgrade, and old add-ons",
		Long: `List what EKS warns about before an upgrade, and old add-ons.

  eks_insight          a check that EKS made of the cluster and that does not
                       pass, such as an API in use that the next version of
                       Kubernetes removes
  eks_addon            an add-on older than the default for the Kubernetes
                       version, no longer offered for it, or with a problem

EKS repeats its checks once a day. Whether a cluster can go back after an
upgrade is left out, see "bornage aws eks list-insights". Only add-ons that EKS
manages are compared. For the end of support, see "bornage expiring", and for
the images that run in the cluster "bornage vulnerable".`,
		Example: `  bornage outdated -t lab-east
  bornage outdated -g sandbox eks_addon`,
		ValidArgs: engine.OutdatedTypes(),
		Args:      cobra.ArbitraryArgs, // the engine names the valid types
		RunE: func(cmd *cobra.Command, args []string) error {
			e, targets, err := a.scoped()
			if err != nil {
				return err
			}
			return a.emit(e.Outdated(cmd.Context(), targets, args))
		},
	})
}

func (a *app) snapshotCmd() *cobra.Command {
	var operations []string
	cmd := &cobra.Command{
		Use:   "snapshot FILE",
		Short: "Save the inventory of one target to a file, for a later diff",
		Long: `Save the inventory of one target to a file, for a later diff.

Reads the catalog with every field, or the operations you name. What needs a
call for each bucket, function, database snapshot or target group is only read
when named, for example --operation "s3api get-bucket-policy-status". The file
is created for your user only and never overwritten. bornage keeps no copy and
does not encrypt it. FILE "-" writes to standard output, so you can pipe the
snapshot into an encryption tool.`,
		Example: `  bornage snapshot -t lab-east before.json
  bornage snapshot -t lab-east - | age -r age1... > before.json.age`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			e, targets, err := a.scoped()
			if err != nil {
				return err
			}
			// Fail on a bad path before AWS is contacted.
			out := a.out
			var file *os.File
			if args[0] != "-" {
				if file, err = create(args[0]); err != nil {
					return err
				}
				out = file
			}
			snap, rep, err := e.Snapshot(cmd.Context(), targets, operations)
			if err == nil && snap != nil {
				if snap.Encode(out) != nil {
					err = errNoSave
				}
			}
			if file != nil {
				if file.Close() != nil && err == nil {
					err = errNoSave
				}
				if err != nil || snap == nil {
					os.Remove(args[0]) // created above, holds nothing useful
				}
				return a.emit(rep, err)
			}
			if err == nil && snap == nil {
				return a.emit(rep, nil)
			}
			a.failed = rep.Failed()
			return err
		},
	}
	cmd.Flags().StringArrayVar(&operations, "operation", nil, "operation to include, repeatable, default all but the ones with a call per item")
	return a.scopeFlags(cmd)
}

// create opens a new file for the current user only.
func create(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil, errSaved
	}
	if err != nil {
		return nil, errNoSave
	}
	return file, nil
}

func (a *app) diffCmd() *cobra.Command {
	return a.scopeFlags(&cobra.Command{
		Use:   "diff BEFORE [AFTER]",
		Short: "Show what changed between two snapshots, or since one",
		Long: `Show what changed between two snapshots, or since one.

With two files nothing is contacted. With one file and a target, the same
operations are read again and compared. A resource is only called added or
removed when both lists are complete. "-" reads a snapshot from standard input.
Differences do not change the exit code, look at "matched".`,
		Example: `  bornage diff before.json after.json
  bornage diff before.json -t lab-east`,
		Args: cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if live := len(a.targets)+len(a.groups) > 0; live == (len(args) == 2) || (len(args) == 2 && args[0] == "-" && args[1] == "-") {
				return errUsage
			}
			if err := a.check(); err != nil {
				return err
			}
			sides := make([]*engine.Snapshot, len(args))
			for i, path := range args {
				var err error
				if sides[i], err = load(a, path, engine.ReadSnapshot); err != nil {
					return err
				}
			}
			if len(sides) == 2 {
				return a.emit(engine.Diff(sides[0], sides[1]))
			}
			e, targets, err := a.scoped()
			if err != nil {
				return err
			}
			if len(targets) == 1 && !sides[0].Covers(targets[0]) {
				return engine.ErrSnapshotScope // before AWS is contacted
			}
			after, rep, err := e.Snapshot(cmd.Context(), targets, sides[0].Names())
			if err != nil || after == nil {
				return a.emit(rep, err)
			}
			rep, err = engine.Diff(sides[0], after)
			rep.Freshness = "live"
			return a.emit(rep, err)
		},
	})
}

func (a *app) verifyCmd() *cobra.Command {
	var file string
	cmd := a.scopeFlags(&cobra.Command{
		Use:   "verify INVARIANT ID...",
		Short: "Check a statement about the network, with evidence",
		Long: `Check a statement about the network, with evidence.

  no-internet-gateway-path
      The internet has no way into the subnet through an internet gateway of
      its VPC, whatever addresses and security groups are there. For a VPC it
      must hold for every subnet.

You name the subnets or VPCs, by ID. Each one gets a status:

  violated      every hop of the way in was observed, "path" lists them
  satisfied     every fact that the answer rests on was observed
  inconclusive  something was not seen or is outside the model, "because"
                names it

"evidence" lists the reads behind the answer, to repeat with "bornage aws".

Satisfied is about this statement in this model. It does not mean private: a
load balancer, a peering, a transit gateway or a VPN can still lead there. A
route to a firewall endpoint or to an appliance is inconclusive.

It reads one target live, or with --snapshot a file that "bornage snapshot"
wrote, without contacting anything. To check a change, run it on a snapshot
from before and one from after. "-" reads the snapshot from standard input.

Two programs work out every answer. When they differ it is inconclusive, with
judges_disagree, or judge_failed when the second one gave none.

What is violated comes first, then what is inconclusive. The exit code is 0
only when every status is satisfied and no read failed.`,
		Example: `  bornage verify no-internet-gateway-path vpc-0123456789abcdef0 -t lab-east
  bornage verify no-internet-gateway-path subnet-0123456789abcdef0 --snapshot after.json`,
		ValidArgs: []string{engine.NoInternetGatewayPath},
		Args:      cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			if args[0] != engine.NoInternetGatewayPath {
				return &engine.NameError{Err: engine.ErrInvariant, Label: "Invariants", Names: []string{engine.NoInternetGatewayPath}}
			}
			if live := len(a.targets)+len(a.groups) > 0; live == (file != "") {
				return errUsage
			}
			var rep report.Report
			if file != "" {
				if err := a.check(); err != nil {
					return err
				}
				snap, err := load(a, file, engine.ReadSnapshot)
				if err != nil {
					return err
				}
				if rep, err = engine.VerifySnapshot(cmd.Context(), snap, args[1:]); err != nil {
					return err
				}
			} else {
				e, targets, err := a.scoped()
				if err != nil {
					return err
				}
				if rep, err = e.Verify(cmd.Context(), targets, args[1:]); err != nil {
					return err
				}
			}
			proven := engine.Satisfied(rep)
			err := a.emit(rep, nil)
			a.failed = a.failed || !proven
			return err
		},
	})
	cmd.Flags().StringVar(&file, "snapshot", "", "judge this snapshot file instead of a live target")
	return cmd
}

func load[T any](a *app, path string, read func(io.Reader) (*T, error)) (*T, error) {
	if path == "-" {
		return read(a.in)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errNoSnapshot
	}
	defer f.Close()
	return read(f)
}

func (a *app) opsCmd() *cobra.Command {
	return &cobra.Command{
		Use: "ops [SERVICE [OPERATION]]", Short: "List readable operations, or the fields of one",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 2 {
				return errUsage
			}
			return nil
		},
		RunE: func(_ *cobra.Command, args []string) error {
			return a.emit(engine.Operations(strings.Join(args, " ")))
		},
	}
}

func (a *app) targetCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "target", Aliases: []string{"profile", "context"}, Short: "Inspect configured targets", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() }}
	cmd.AddCommand(&cobra.Command{Use: "list", Short: "List configured targets without contacting AWS", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			cfg, err := config.Load(config.Path())
			if err != nil {
				return err
			}
			rep := engine.Targets(cfg.Targets)
			if len(cfg.Clusters) > 0 {
				rep.Results = append(rep.Results, engine.Clusters(cfg.Clusters))
			}
			return a.emit(rep, nil)
		}})
	return cmd
}

func (a *app) doctorCmd() *cobra.Command {
	live := false
	cmd := &cobra.Command{
		Use: "doctor", Short: "Check the config and the adapters",
		Long: `Check the config and the adapters.

By default this starts no process and contacts nothing. With --live it runs
the AWS CLI for the selected targets and confirms account and role, and
kubectl for the selected clusters and confirms their uid.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := a.check(); err != nil {
				return err
			}
			cfg, cfgErr := config.Load(config.Path())
			var e *engine.Engine
			var targets []config.Target
			var clusters []config.Cluster
			if cfgErr == nil {
				e = a.engine(cfg, "cli")
			}
			if live {
				if cfgErr != nil {
					return cfgErr
				}
				var err error
				if len(a.named) > 0 {
					if clusters, err = cfg.SelectClusters(a.named); err != nil {
						return err
					}
				}
				if len(a.targets)+len(a.groups) > 0 || len(clusters) == 0 {
					if targets, err = cfg.Select(a.targets, a.groups); err != nil {
						return err
					}
				}
			} else if len(a.targets)+len(a.groups)+len(a.named) > 0 {
				return errUsage
			}
			return a.emit(engine.Doctor(cmd.Context(), e, cfgErr, targets, clusters))
		},
	}
	cmd.Flags().BoolVar(&live, "live", false, "also confirm the identity of the selected targets and clusters")
	return a.clusterFlag(a.scopeFlags(cmd))
}

func (a *app) policyCmd() *cobra.Command {
	var operations []string
	var trace, exposed, expiring, vulnerable, outdated, verify, optional, kubernetes bool
	cmd := &cobra.Command{
		Use: "policy", Short: "Print the least-privilege IAM policy or Kubernetes ClusterRole",
		Long: `Print the least-privilege IAM policy for the whole catalog, for some
operations, for trace and unused, for exposed, for expiring, for outdated, for
verify, or for vulnerable. With targets selected it is limited to their Regions.
Two reads are left out unless --optional or --operation names them, because
everything else works without them: what IAM roles allow, for trace and exposed,
and what AWS Compute Optimizer calls idle, for unused. What ECR and Amazon
Inspector found in images is only included with --vulnerable. bornage never
prints the permission to pull images, which --scan needs for private ones.
With Lambda included it denies kms:Decrypt, which hides environment variables.
Nothing is sent to AWS.

--kubernetes prints a ClusterRole instead, that may list what "bornage ops
kube" names and nothing else. It does not include Secrets or ConfigMaps.`,
		Example: `  bornage policy --kubernetes | kubectl --context platform apply -f -
  bornage policy -t lab-east --operation "ec2 describe-instances"
  bornage policy --trace`,
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if kubernetes {
				if trace || exposed || expiring || vulnerable || outdated || verify || optional || len(operations)+len(a.targets)+len(a.groups) > 0 {
					return errUsage
				}
				data, err := catalog.ClusterRole()
				if err != nil {
					return err
				}
				return a.write(data)
			}
			var ops, named []*catalog.Op
			for _, name := range operations {
				op := catalog.Find(name)
				if op == nil {
					return engine.ErrOperation
				}
				named = append(named, op)
			}
			if trace {
				ops = append(ops, engine.TraceOperations()...)
			}
			if exposed {
				ops = append(ops, engine.ExposedOperations()...)
			}
			if expiring {
				ops = append(ops, engine.ExpiringOperations()...)
			}
			if outdated {
				ops = append(ops, engine.OutdatedOperations()...)
			}
			if verify {
				ops = append(ops, engine.VerifyOperations()...)
			}
			if vulnerable { // all of it is optional, so asking for it is enough
				named = append(named, engine.VulnerableOperations()...)
			}
			if len(ops)+len(named) == 0 {
				for i := range catalog.Ops {
					ops = append(ops, &catalog.Ops[i])
				}
				ops = append(ops, engine.OutdatedOperations()...)
			}
			ops = append(slices.DeleteFunc(ops, func(op *catalog.Op) bool { return op.Optional && !optional }), named...)
			var regions []string
			if len(a.targets)+len(a.groups) > 0 {
				cfg, err := config.Load(config.Path())
				if err != nil {
					return err
				}
				targets, err := cfg.Select(a.targets, a.groups)
				if err != nil {
					return err
				}
				for _, t := range targets {
					regions = append(regions, t.Region)
				}
			}
			data, err := catalog.Policy(ops, regions)
			if err != nil {
				return err
			}
			return a.write(data)
		},
	}
	f := cmd.Flags()
	f.StringArrayVar(&operations, "operation", nil, "operation to allow, repeatable")
	f.BoolVar(&trace, "trace", false, "allow what trace and unused read")
	f.BoolVar(&exposed, "exposed", false, "allow what exposed reads")
	f.BoolVar(&expiring, "expiring", false, "allow what expiring reads")
	f.BoolVar(&outdated, "outdated", false, "allow what outdated reads")
	f.BoolVar(&verify, "verify", false, "allow what verify reads")
	f.BoolVar(&vulnerable, "vulnerable", false, "allow what vulnerable reads from ECR and Amazon Inspector")
	f.BoolVar(&kubernetes, "kubernetes", false, "print the ClusterRole for the reader of a cluster")
	f.BoolVar(&optional, "optional", false, "also allow the optional reads among those")
	f.StringArrayVarP(&a.targets, "target", "t", nil, "limit to the Region of this target, repeatable")
	f.StringArrayVarP(&a.groups, "group", "g", nil, "limit to the Regions of this group, repeatable")
	return cmd
}

func (a *app) configCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "config", Short: "Manage the bornage config file", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return cmd.Help() }}
	cmd.AddCommand(a.initCmd(), a.runFlags(&cobra.Command{Use: "profiles", Short: "List the AWS profiles on this machine, to choose from",
		Long: `List the AWS profiles on this machine, to choose from.

The AWS CLI reads the names from its own config. Nothing is contacted, and no
profile can be read by bornage until it is in the bornage config.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := a.check(); err != nil {
				return err
			}
			return a.emit(a.engine(&config.Config{}, "cli").Profiles(cmd.Context()))
		}}))
	return cmd
}

func (a *app) initCmd() *cobra.Command {
	var profiles []string
	var region string
	cmd := &cobra.Command{Use: "init", Short: "Write a config, from the AWS profiles you name or to fill in",
		Long: `Write a config, from the AWS profiles you name or to fill in.

With --profile it asks AWS for the account and role behind each profile and
writes them down, so that bornage refuses the profile if it ever leads
elsewhere. It writes nothing unless every profile answers, and signs in to
none. Without --profile it writes an example for you to edit.

An existing config is never changed.`,
		Example: `  bornage config profiles
  bornage config init --profile sandbox --profile prod=company-production
  bornage config init --profile sandbox --region sa-east-1`,
		Args: cobra.NoArgs}
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		path := config.Path()
		given := cmd.Flags().Changed
		if !given("profile") {
			if given("region") {
				return config.ErrRegion
			}
			if err := config.Init(path); err != nil {
				return err
			}
			return a.write([]byte("Wrote " + path + "\nReplace the placeholder values, then run: bornage doctor\n"))
		}
		if err := a.check(); err != nil {
			return err
		}
		chosen, err := config.Choices(profiles)
		if err != nil {
			return err
		}
		if given("region") && !config.ValidRegion(region) {
			return config.ErrRegion
		}
		if err := config.Absent(path); err != nil {
			return err
		}
		targets, rep, err := a.engine(&config.Config{}, "cli").Setup(cmd.Context(), chosen, region)
		if err != nil {
			return err
		}
		if len(targets) == 0 {
			return a.emit(rep, nil)
		}
		rep.Results[0].Note = "Wrote " + path + ". Check that these are the accounts and roles you mean. If a role may do more than read, give bornage one of its own, see: bornage policy"
		// A report that does not fit --bytes must fail before the file exists.
		data, err := a.render(rep)
		if err != nil {
			return err
		}
		if err := config.Create(path, targets); err != nil {
			return err
		}
		return a.write(data)
	}
	cmd.Flags().StringArrayVar(&profiles, "profile", nil, "AWS profile to include, as PROFILE or NAME=PROFILE, repeatable")
	cmd.Flags().StringVar(&region, "region", "", "Region for all of them, instead of the one in each profile")
	return a.runFlags(cmd)
}

func (a *app) mcpCmd() *cobra.Command {
	return a.clusterFlag(a.scopeFlags(&cobra.Command{
		Use: "mcp", Short: "Serve the selected targets to an MCP client over stdio",
		Long: `Serve the selected targets to an MCP client over stdio.

The targets and clusters are fixed when the server starts. A client can narrow
them but never add one. --limit, --bytes, --concurrency and --timeout are ceilings.`,
		Example: `  bornage mcp -t lab-east --bytes 16384`,
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := a.check(); err != nil {
				return err
			}
			cfg, err := config.Load(config.Path())
			if err != nil {
				return err
			}
			var targets []config.Target
			var clusters []config.Cluster
			if len(a.named) > 0 {
				if clusters, err = cfg.SelectClusters(a.named); err != nil {
					return err
				}
			}
			if len(a.targets)+len(a.groups) > 0 || len(clusters) == 0 {
				if targets, err = cfg.Select(a.targets, a.groups); err != nil {
					return err
				}
			}
			return mcpserver.Serve(cmd.Context(), a.engine(cfg, "mcp"), targets, clusters, a.output, Version(), a.in, a.out)
		},
	}))
}
