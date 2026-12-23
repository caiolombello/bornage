package engine

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/caiolombello/bornage/internal/catalog"
	"github.com/caiolombello/bornage/internal/config"
	"github.com/caiolombello/bornage/internal/report"
)

const (
	systemNamespace = "/api/v1/namespaces?limit=1&fieldSelector=metadata.name%3Dkube-system"
	podIdentity     = "eks describe-pod-identity-association"
	callerIdentity  = "sts get-caller-identity"
)

// kubectl asks a cluster for one fixed path. "get --raw" can only read, and
// the paths come from the catalog. The kubeconfig and the context are always
// named, so the current context never decides.
func (e *Engine) kubectl(ctx context.Context, k config.Cluster, path string) ([]byte, string) {
	file := k.Kubeconfig
	if file == "" {
		home, err := os.UserHomeDir()
		if err != nil || !filepath.IsAbs(home) {
			return nil, "invalid_home"
		}
		file = filepath.Join(home, ".kube", "config")
	}
	return e.start(ctx, "kubectl", "--kubeconfig", file, "--context", k.Context, "get", "--raw", path)
}

type kubePage struct {
	Kind string `json:"kind"`
	Meta struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
	Items []json.RawMessage `json:"items"`
}

func readPage(data []byte) (p kubePage, ok bool) {
	return p, decode(data, &p) && strings.HasSuffix(p.Kind, "List")
}

// attestCluster confirms that the context leads to the configured cluster
// before anything else is read with it.
func (e *Engine) attestCluster(ctx context.Context, k config.Cluster) string {
	data, code := e.kubectl(ctx, k, systemNamespace)
	if code != "" {
		return code
	}
	var list struct {
		Items []struct {
			Meta struct {
				Name string `json:"name"`
				UID  string `json:"uid"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if !decode(data, &list) {
		return "invalid_response"
	}
	if len(list.Items) != 1 || list.Items[0].Meta.Name != "kube-system" || list.Items[0].Meta.UID != k.UID {
		return "cluster_mismatch"
	}
	return ""
}

var pageToken = regexp.MustCompile(`^[A-Za-z0-9_.=-]+$`)

// readKube lists one kind over all namespaces.
func (e *Engine) readKube(ctx context.Context, k config.Cluster, r read) ([]report.Record, bool, string) {
	var out []report.Record
	more, code := e.pages(ctx, k, r.op.Kube, func(object json.RawMessage) bool {
		rows, ok := r.op.Kube.Rows(object)
		if !ok {
			return false
		}
		clean, ok := validate(rows, r)
		out = append(out, clean...)
		return ok
	})
	if code != "" {
		return nil, false, code
	}
	rows, cut := sorted(out, r.op)
	return rows, cut || more, ""
}

// pages hands over every object of one kind, page by page. It tells whether
// some are left. An object that take refuses spoils the whole read.
func (e *Engine) pages(ctx context.Context, k config.Cluster, list *catalog.KubeList, take func(json.RawMessage) bool) (bool, string) {
	token := ""
	for asked := 0; ; {
		data, code := e.kubectl(ctx, k, list.Path(token))
		if code == "not_installed" && list.Addon {
			return false, ""
		}
		if code != "" {
			return false, code
		}
		page, ok := readPage(data)
		if !ok {
			return false, "invalid_response"
		}
		for _, object := range page.Items {
			if !take(object) {
				return false, "invalid_response"
			}
		}
		asked += list.Size()
		if token = page.Meta.Continue; token == "" || asked >= sourceLimit {
			return token != "", ""
		}
		if len(token) > 8192 || !pageToken.MatchString(token) {
			return false, "invalid_response"
		}
	}
}

func clusterResult(k config.Cluster) report.Result {
	return report.Result{Cluster: &report.Cluster{Name: k.Name}}
}

// KubeInventory lists one kind of object in each cluster through kubectl.
func (e *Engine) KubeInventory(ctx context.Context, clusters []config.Cluster, in Inventory) (report.Report, error) {
	r, err := prepare(catalog.FindKube(in.Operation), in)
	if err != nil {
		return report.Report{}, err
	}
	return e.fan(ctx, r.op.Name(), "live", len(clusters), r, func(ctx context.Context, i int) report.Result {
		res := clusterResult(clusters[i])
		code := "deadline_or_cancelled"
		if ctx.Err() == nil {
			code = e.attestCluster(ctx, clusters[i])
		}
		if code != "" {
			res.Error = problem(code)
			return res
		}
		rows, more, code := e.readKube(ctx, clusters[i], r)
		if code != "" {
			res.Error = problem(code)
			return res
		}
		return shape(res, rows, more, r, 0)
	})
}

// kubeState is a cluster together with the AWS target it runs in.
type kubeState struct {
	cluster config.Cluster
	target  *config.Target // nil when it is not linked, or could not be read
	loads   []*load
	byID    map[string]*load
	of      map[string]*load // by pod
}

// estateOf attests both sides. The cluster is read even when the target is
// not, because most answers do not need it.
func (e *Engine) estateOf(ctx context.Context, k config.Cluster, res *report.Result) (*kubeState, []report.Source) {
	if code := e.attestCluster(ctx, k); code != "" {
		res.Error = problem(code)
		return nil, nil
	}
	s := &kubeState{cluster: k, target: e.cfg.Linked(k)}
	if s.target == nil {
		return s, nil
	}
	res.Scope = scope(*s.target)
	if code := e.attest(ctx, *s.target); code != "" {
		s.target = nil
		return s, []report.Source{{Operation: callerIdentity, Error: problem(code)}}
	}
	return s, nil
}

// read runs operations of both sides at once.
func (e *Engine) readEstate(ctx context.Context, s *kubeState, ops []*catalog.Op, l *lists) ([][]report.Record, []report.Source) {
	rows, sources := make([][]report.Record, len(ops)), make([]report.Source, len(ops))
	each(len(ops), e.Workers, func(i int) {
		r := read{op: ops[i], fields: allFields(ops[i]), lists: l, public: true, partial: ops[i].OnRequest}
		if ops[i].Kube == nil {
			if ops[i].Name() == podIdentity {
				r.parent = s.cluster.EKSCluster
			}
			got, source := e.readEach(ctx, *s.target, []read{r})
			rows[i], sources[i] = got[0], source[0]
			return
		}
		sources[i].Operation = ops[i].Name()
		code := "deadline_or_cancelled"
		if ctx.Err() == nil {
			rows[i], sources[i].Truncated, code = e.readKube(ctx, s.cluster, r)
		}
		sources[i].Observed, sources[i].Error = len(rows[i]), problem(code)
	})
	return rows, sources
}

// forTarget leaves out the AWS reads when there is no target to ask, and the
// ones about EKS when the cluster is not known by a name there.
func (s *kubeState) forTarget(ops []*catalog.Op) []*catalog.Op {
	return slices.DeleteFunc(ops, func(op *catalog.Op) bool {
		return op.Kube == nil && (s.target == nil || (op.Name() == podIdentity && s.cluster.EKSCluster == ""))
	})
}

// join adds the references that lead from the cluster to AWS, and the ones
// that take two reads inside the cluster.
func (s *kubeState) join(g *graph) {
	balancers := map[string]node{}
	for _, kind := range []string{"load_balancer", "classic_load_balancer"} {
		for _, row := range g.rows[kind] {
			if name, ok := row.Get("dns_name").(string); ok {
				balancers[strings.ToLower(name)] = node{kind, row[0].Value.(string)}
			}
		}
	}
	for _, kind := range fronts {
		for _, row := range g.rows[kind] {
			for _, host := range texts(row.Get("load_balancer_hosts")) {
				if from, ok := balancers[host]; ok {
					g.link(edge{from, node{kind, row[0].Value.(string)}, "load_balancer_hosts", false})
				}
			}
		}
	}
	for _, row := range g.rows["kube_service_account"] {
		if role, ok := s.annotated(row); ok {
			g.link(edge{node{"kube_service_account", row[0].Value.(string)}, node{"role", role}, "role_arn", false})
		}
	}
	for account, role := range s.identities(g) {
		g.link(edge{node{"kube_service_account", account}, node{"role", role}, "pod_identity", false})
	}
	// Straight from a service to what it reaches, so that a trace does not
	// spend a step on pods that come and go.
	workload, linked := map[string]string{}, map[[2]string]bool{}
	for _, row := range g.rows["kube_pod"] {
		if id, ok := row.Get("workload").(string); ok && id != catalog.Withheld {
			workload[row[0].Value.(string)] = id
		}
	}
	for _, row := range g.rows["kube_endpoints"] {
		service := row[0].Value.(string)
		for _, pod := range texts(row.Get("pods")) {
			if id := workload[pod]; id != "" && !linked[[2]string{service, id}] {
				linked[[2]string{service, id}] = true
				g.link(edge{node{"kube_service", service}, node{"kube_workload", id}, "pods", false})
			}
		}
	}
}

// annotated returns the role that an annotation of a service account names. A
// role of another account keeps its whole ARN, because the target cannot say
// anything about it.
func (s *kubeState) annotated(row report.Record) (string, bool) {
	arn, ok := row.Get("role_arn").(string)
	if !ok {
		return "", false
	}
	if v, ok := (&catalog.Field{Kind: catalog.ARN}).Check(arn); !ok || v == nil {
		return "", false
	}
	name, ok := (&catalog.Field{Kind: catalog.IAMName}).Check(arn)
	if !ok {
		return "", false
	}
	if s.target == nil || owner(arn) != s.target.Account {
		return arn, true
	}
	return name.(string), true
}

// identities returns the role of each service account that EKS Pod Identity
// gives one to. The answer is only used when a node of the cluster is an
// instance that AWS says belongs to the EKS cluster in the config. A wrong
// name there would otherwise show the roles of another cluster.
func (s *kubeState) identities(g *graph) map[string]string {
	out := map[string]string{}
	if !s.confirmed(g) {
		return out
	}
	for _, row := range g.rows["pod_identity"] {
		if row.Get("cluster_name") == s.cluster.EKSCluster {
			out[fmt.Sprint(row.Get("namespace"), "/", row.Get("service_account"))] = fmt.Sprint(row.Get("role_name"))
		}
	}
	return out
}

func (s *kubeState) confirmed(g *graph) bool {
	names := map[string]any{}
	for _, row := range g.rows["instance"] {
		names[row[0].Value.(string)] = row.Get("eks_cluster_name")
	}
	return s.cluster.EKSCluster != "" && slices.ContainsFunc(g.rows["kube_node"], func(row report.Record) bool {
		id, _ := row.Get("instance_id").(string)
		return names[id] == s.cluster.EKSCluster
	})
}

// link notes that a claim about Pod Identity is missing.
func (s *kubeState) doubt(g *graph) string {
	if source, read := g.sources["pod_identity"]; !read || source.Error != nil || s.confirmed(g) {
		return ""
	}
	return " Roles from EKS Pod Identity are left out, because no node was found to be an instance of the EKS cluster in the config."
}

// ClusterTraceTypes returns the types a trace of a cluster can list.
func ClusterTraceTypes() []string {
	kinds := append(TraceTypes(), "kube_workload")
	for i := range catalog.Kube {
		if op := &catalog.Kube[i]; op.Extends == "" && !op.OnRequest {
			kinds = append(kinds, op.Node)
		}
	}
	slices.Sort(kinds)
	return kinds
}

// clusterOps returns the kinds that a trace and exposed can use.
func clusterOps() []*catalog.Op {
	var ops []*catalog.Op
	for i := range catalog.Kube {
		if op := &catalog.Kube[i]; !op.OnRequest {
			ops = append(ops, op)
		}
	}
	return ops
}

// TraceCluster follows references inside one cluster, and into the target it
// is linked to.
func (e *Engine) TraceCluster(ctx context.Context, clusters []config.Cluster, in Trace) (report.Report, error) {
	m := traceInput.FindStringSubmatch(in.ID)
	if m == nil || len(clusters) != 1 || in.Depth < 1 || in.Depth > 6 {
		return report.Report{}, ErrTrace
	}
	if err := cmp.Or(checkTypes(in.Types, ClusterTraceTypes()), e.limits()); err != nil {
		return report.Report{}, err
	}
	short := func(kind string) string { return strings.ReplaceAll(strings.TrimPrefix(kind, "kube_"), "_", "") }
	return e.traced(ctx, in, clusterResult(clusters[0]), func(ctx context.Context, res *report.Result) *graph {
		s, extra := e.estateOf(ctx, clusters[0], res)
		if s == nil {
			return nil
		}
		ops := s.forTarget(append(append(clusterOps(), graphOps()...), catalog.Find(podIdentity)))
		rows, sources := e.readEstate(ctx, s, ops, &lists{})
		g := newGraph(ops, rows, sources)
		s.join(g)
		if s.target != nil {
			g.block = func() *blockade { return e.blockade(ctx, *s.target) }
		}
		g.reads = append(extra, g.reads...)
		res.Note = strings.TrimSpace(s.doubt(g))
		return g
	}, func(n node) bool {
		// A workload is called deployment/shop/web, which is also how one asks
		// for anything else: service/shop/web.
		return n.id == in.ID || (n.id == m[2] && m[1] != "" && short(m[1]) == short(n.kind))
	}, m[1] == "" || m[1] == "role")
}

// fronts are the kinds that can bring traffic in from outside.
var fronts = []string{"kube_service", "kube_ingress", "kube_gateway"}

const (
	kubePods  = "kube pods"
	kubeNodes = "kube nodes"
)

var (
	templates   = []string{"kube deployments", "kube statefulsets", "kube daemonsets", "kube cronjobs", "kube jobs", kubePods}
	bindingOps  = []string{"kube clusterrolebindings", "kube rolebindings"}
	rbac        = append([]string{"kube clusterroles", "kube roles", "kube serviceaccounts"}, bindingOps...)
	inbound     = []string{"kube services", "kube ingresses", "kube gateways"}
	routing     = append([]string{"kube endpointslices", "kube httproutes"}, inbound...)
	inboundAWS  = append([]string{"elbv2 describe-load-balancers", "elbv2 describe-listeners", classicList, owners[0], kubeNodes}, slices.Concat(network, vpcBlocks)...)
	workloadAWS = []string{roleDetails, podIdentity, owners[0], kubeNodes}
)

// clusterRules says what counts as dangerous in a cluster. What the internet
// reaches comes first, then what could take over the cluster from inside.
var clusterRules = []exposedRule{
	{node: "kube_service", needs: inbound[:1], helps: inboundAWS, find: func(x *exposure) ([]report.Record, bool) { return x.inbound("kube_service") }},
	{node: "kube_ingress", needs: inbound[:2], helps: inboundAWS, find: func(x *exposure) ([]report.Record, bool) { return x.inbound("kube_ingress") }},
	{node: "kube_gateway", needs: []string{inbound[0], inbound[2]}, helps: inboundAWS, find: func(x *exposure) ([]report.Record, bool) { return x.inbound("kube_gateway") }},
	{node: "kube_public_workload", needs: append(routing, templates...), helps: slices.Concat(inboundAWS, workloadAWS, rbac), find: (*exposure).publicWorkloads},
	{node: "kube_binding", needs: bindingOps, find: (*exposure).openBindings},
	{node: "kube_admin", needs: append(rbac, templates...), helps: workloadAWS, find: (*exposure).admins},
	{node: "kube_privileged_workload", needs: templates, helps: append(workloadAWS, rbac...), find: (*exposure).privileged},
	{node: "kube_floating_image", needs: templates, find: (*exposure).floating},
	{node: "kube_open_namespace", needs: []string{"kube networkpolicies", kubePods}, whole: true, find: (*exposure).openNamespaces},
}

const (
	clusterNote = "Describes what the cluster is configured to allow, which can be intended. bornage does not check firewalls outside AWS, ports that a pod opens directly on its node, admission controllers or the policies that Cilium or Calico add. " +
		"A workload without a role can often still use the one of its node."
	unlinkedNote = " A load balancer with a host name can only be judged when the cluster is linked to its AWS target in the config."
)

// ClusterExposedTypes returns the types exposed can judge in a cluster.
func ClusterExposedTypes() []string {
	var kinds []string
	for _, r := range clusterRules {
		kinds = append(kinds, r.node)
	}
	return kinds
}

// ExposedInClusters lists what is dangerous in each cluster.
func (e *Engine) ExposedInClusters(ctx context.Context, clusters []config.Cluster, types []string) (report.Report, error) {
	return surveyOf(ctx, e, "exposed", clusters, clusterResult, types, ClusterExposedTypes(), func(ctx context.Context, k config.Cluster) report.Result {
		res, found := e.exposedCluster(ctx, k, types)
		digest(&res, found, types, "type")
		return res
	})
}

func (e *Engine) exposedCluster(ctx context.Context, k config.Cluster, types []string) (report.Result, []report.Record) {
	var rules []exposedRule
	for _, r := range clusterRules {
		if len(types) == 0 || slices.Contains(types, r.node) {
			rules = append(rules, r)
		}
	}
	res := clusterResult(k)
	s, extra := e.estateOf(ctx, k, &res)
	if s == nil {
		return res, nil
	}
	res.Note = clusterNote
	x := &exposure{lists: &lists{}, sources: map[string]report.Source{}, index: map[node]report.Record{}, k: s}
	if s.target != nil {
		x.account = s.target.Account
	}
	names := func(r exposedRule) []string { return r.reads() }
	var ops []*catalog.Op
	for _, op := range clusterOps() {
		if slices.ContainsFunc(rules, func(r exposedRule) bool { return slices.Contains(names(r), op.Name()) }) {
			ops = append(ops, op)
		}
	}
	ops = s.forTarget(append(ops, named(rules, names)...))
	rows, sources := e.readEstate(ctx, s, ops, x.lists)
	for _, source := range sources {
		x.sources[source.Operation] = source
	}
	x.order = append(extra, sources...)
	x.g = newGraph(ops, rows, sources)
	s.join(x.g)
	for kind, rows := range x.g.rows {
		for _, row := range rows {
			if id := row[0].Value.(string); id != catalog.Withheld { // it could be any of several
				x.index[node{kind, id}] = row
			}
		}
	}
	x.readAccess()
	s.gather(x)
	x.judge(rules, &res)
	res.Note += x.blockNote()
	if slices.ContainsFunc(x.found, func(r report.Record) bool { return r.Get("cluster_access") != nil }) {
		res.Note += clusterAccessNote
	}
	if slices.ContainsFunc(x.found, func(r report.Record) bool { return r.Get("role_access") != nil }) {
		res.Note += accessNote
	}
	if e.cfg.Linked(k) == nil && slices.ContainsFunc(fronts, func(kind string) bool {
		return slices.ContainsFunc(x.g.rows[kind], func(row report.Record) bool { return len(texts(row.Get("load_balancer_hosts"))) > 0 })
	}) {
		res.Note += unlinkedNote
	}
	res.Note += s.doubt(x.g)
	x.g.reads = x.order
	x.g.account(&res)
	return res, x.found
}

// load is what runs in a cluster under one name: a workload, or a pod without
// one. It joins the template with the pods, because a cluster can add
// containers to a pod that its template does not show.
type load struct {
	id, namespace, account string
	token                  any // whether the pod asks for a token, nil when it leaves that to the account
	beyond, moving         []string
}

func (s *kubeState) gather(x *exposure) {
	s.byID, s.of = map[string]*load{}, map[string]*load{}
	put := func(id string, row report.Record) *load {
		l := s.byID[id]
		if l == nil {
			l = &load{id: id, namespace: fmt.Sprint(row.Get("namespace")), token: row.Get("mounts_token")}
			l.account, _ = row.Get("service_account").(string)
			s.byID[id], s.loads = l, append(s.loads, l)
		}
		if token := row.Get("mounts_token"); token == true || (token == nil && l.token == false) { // one pod with a token is enough
			l.token = token
		}
		l.beyond, l.moving = add(l.beyond, texts(row.Get("beyond_baseline"))...), add(l.moving, texts(row.Get("floating_images"))...)
		return l
	}
	for _, kind := range []string{"kube_deployment", "kube_statefulset", "kube_daemonset", "kube_cronjob"} {
		for _, row := range x.g.rows[kind] {
			// Scaled to zero or suspended, it runs nothing.
			if zero, ok := number(row.Get("desired")); (ok && zero == 0) || row.Get("suspended") == true {
				continue
			}
			put(row[0].Value.(string), row)
		}
	}
	jobs := map[string]string{}
	for _, row := range x.g.rows["kube_job"] {
		if parent, ok := row.Get("workload").(string); ok {
			jobs[row[0].Value.(string)] = parent
		}
	}
	for _, row := range x.g.rows["kube_pod"] {
		if phase := row.Get("phase"); phase == "Succeeded" || phase == "Failed" {
			continue
		}
		pod := row[0].Value.(string)
		id, ok := row.Get("workload").(string)
		if !ok || id == catalog.Withheld {
			id = "pod/" + pod
		}
		s.of[pod] = put(cmp.Or(jobs[id], id), row)
	}
	slices.SortFunc(s.loads, func(a, b *load) int {
		return cmp.Or(cmp.Compare(rank(a.namespace), rank(b.namespace)), strings.Compare(a.id, b.id))
	})
}

// rank puts what Kubernetes brings along after what the owner installed. It
// is privileged by design, and nobody should have to read it first.
func rank(namespace string) int {
	if strings.HasPrefix(namespace, "kube-") {
		return 1
	}
	return 0
}

func (x *exposure) danger(kind, id, why string, ports []string, l *load) report.Record {
	some := func(v []string) any {
		if len(v) == 0 {
			return nil
		}
		return v
	}
	r := report.Record{{Name: "type", Value: kind}, {Name: "id", Value: id}, {Name: "why", Value: why}, {Name: "ports", Value: some(ports)},
		{Name: "beyond_baseline", Value: nil}, {Name: "service_account", Value: nil}, {Name: "cluster_access", Value: nil}, {Name: "role", Value: nil}, {Name: "role_access", Value: nil}}
	if l == nil {
		return r
	}
	set := func(name string, value any) {
		for i := range r {
			if r[i].Name == name && value != "" {
				r[i].Value = value
			}
		}
	}
	set("beyond_baseline", some(l.beyond))
	set("service_account", l.account)
	level, _ := x.power(l.account, l.namespace)
	account := x.index[node{"kube_service_account", l.account}]
	if account == nil && l.token == nil {
		level = "" // what it does by default is not known
	} else if l.token == false || (l.token == nil && account.Get("mounts_token") == false) {
		level = noToken
	}
	set("cluster_access", level)
	if role, access := x.roleOf(l.account); role != "" {
		set("role", role)
		set("role_access", access)
	}
	return r
}

// roleOf returns the IAM role of a service account. With both kinds, the AWS
// SDKs look at the annotation first.
func (x *exposure) roleOf(account string) (string, string) {
	role, by := "", ""
	for _, ed := range x.g.out[node{"kube_service_account", account}] {
		if ed.to.kind == "role" && (role == "" || (by != "role_arn" && ed.via == "role_arn")) {
			role, by = ed.to.id, ed.via
		}
	}
	return role, x.access[role]
}

const (
	allSecrets        = "all_secrets"
	fullInNamespace   = "full_in_namespace"
	noToken           = "no_token"
	clusterAccessNote = " cluster_access is full when the service account may do everything in the cluster, all_secrets when it may read every Secret, " +
		"full_in_namespace when it may do everything in at least one namespace, and no_token when the pod gets no credentials for the cluster. not_full can still be a lot, and empty means not known."
)

var levels = []string{notFull, fullInNamespace, allSecrets, fullAccess}

// power returns the most that any binding gives a service account, and the
// binding. Empty means that not every binding or role could be read.
func (x *exposure) power(account, namespace string) (level, by string) {
	best, unnamed := 0, false
	groups := []string{"system:serviceaccounts", "system:serviceaccounts:" + namespace, "system:authenticated"}
	for _, kind := range []string{"kube_cluster_role_binding", "kube_role_binding"} {
		for _, row := range x.g.rows[kind] {
			if !slices.Contains(texts(row.Get("service_accounts")), account) &&
				!slices.ContainsFunc(texts(row.Get("groups")), func(g string) bool { return slices.Contains(groups, g) }) {
				continue
			}
			var role report.Record
			if name, ok := row.Get("cluster_role").(string); ok {
				role, unnamed = x.index[node{"kube_cluster_role", name}], unnamed || name == catalog.Withheld
			} else if name, ok := row.Get("role").(string); ok {
				role, unnamed = x.index[node{"kube_role", name}], unnamed || name == catalog.Withheld
			}
			at := 0
			switch {
			case kind == "kube_role_binding" && role.Get("full_access") == true:
				at = 1
			case kind == "kube_role_binding":
			case role.Get("full_access") == true:
				at = 3
			case role.Get("reads_secrets") == true:
				at = 2
			}
			if at > best {
				best, by = at, row[0].Value.(string)
			}
		}
	}
	known := !unnamed && !slices.ContainsFunc(rbac, func(name string) bool {
		_, read := x.sources[name]
		return !read || !x.complete(name)
	})
	if known || best >= 2 { // the other two could be more than what was seen
		return levels[best], by
	}
	return "", ""
}

// way is how traffic from the internet comes in.
type way struct {
	why   string
	ports []string
}

// ways judges every service, ingress or gateway. all is false when one of
// them has an address that bornage cannot judge.
func (x *exposure) ways(kind string) (open map[string]way, all bool) {
	open, all = map[string]way{}, true
	balancers, closed := map[string]way{}, map[string]bool{}
	if x.k.target != nil {
		names := map[string]string{} // by node
		for _, kind := range []string{"load_balancer", "classic_load_balancer"} {
			for _, row := range x.g.rows[kind] {
				names[kind+"/"+row[0].Value.(string)] = strings.ToLower(fmt.Sprint(row.Get("dns_name")))
			}
		}
		modern, sure := x.loadBalancers()
		classic, sureToo := x.classicBalancers()
		for _, r := range slices.Concat(modern, classic) {
			id := r.Get("id").(string)
			balancers[names[fmt.Sprint(r.Get("type"), "/", id)]] = way{"behind open load balancer " + id, texts(r.Get("ports"))}
		}
		complete := sure && sureToo
		for _, name := range slices.Concat(inboundAWS[:3], network[1:]) {
			complete = complete && x.complete(name)
		}
		for _, name := range names {
			if _, ok := balancers[name]; !ok && complete {
				closed[name] = true
			}
		}
	}
	// A controller repeats the address of its own service, which can be
	// limited to some ranges.
	limited := map[string]bool{}
	for _, row := range x.g.rows["kube_service"] {
		if ranges := texts(row.Get("source_ranges")); len(ranges) > 0 && !slices.Contains(ranges, "0.0.0.0/0") && !slices.Contains(ranges, "::/0") {
			for _, ip := range texts(row.Get("load_balancer_ips")) {
				limited[ip] = true
			}
		}
	}
	onNodes, sure := x.openNodes()
	for _, row := range x.g.rows[kind] {
		id := row[0].Value.(string)
		ports := texts(row.Get("ports"))
		if kind == "kube_ingress" {
			ports = []string{"tcp/80"}
			if row.Get("tls") == true {
				ports = append(ports, "tcp/443")
			}
		}
		for _, ip := range slices.Concat(texts(row.Get("load_balancer_ips")), texts(row.Get("external_ips"))) {
			if onInternet(ip) && !limited[ip] {
				open[id] = way{"has a public address", ports}
			}
		}
		for _, host := range texts(row.Get("load_balancer_hosts")) {
			if w, ok := balancers[host]; ok {
				open[id] = w
			} else if !closed[host] {
				all = false
			}
		}
		if len(texts(row.Get("node_ports"))) == 0 {
			continue
		}
		all = all && sure
		var through []string
		for _, listener := range texts(row.Get("node_ports")) {
			protocol, text, _ := strings.Cut(listener, "/")
			port, _ := number(json.Number(text))
			if slices.ContainsFunc(onNodes, func(p string) bool { return covers(p, protocol, port) }) {
				through = append(through, listener)
			}
		}
		if _, ok := open[id]; !ok && len(through) > 0 {
			open[id] = way{"its node port is open on a node with a public address", through}
		}
	}
	return open, all
}

// openNodes returns the ports that the nodes let in from everywhere. sure is
// false when a node has a public address that nothing else is known about.
func (x *exposure) openNodes() (ports []string, sure bool) {
	open := map[string][]string{}
	sure = true
	if x.k.target != nil {
		records, all := x.interfaces("instance")
		for _, r := range records {
			open[r.Get("id").(string)] = texts(r.Get("ports"))
		}
		sure = all && x.complete(network[0]) && x.complete(network[1]) && x.complete(network[3])
	}
	for _, row := range x.g.rows["kube_node"] {
		id, _ := row.Get("instance_id").(string)
		ports = add(ports, open[id]...)
		if len(texts(row.Get("public_ips"))) > 0 && x.index[node{"instance", id}] == nil {
			sure = false
		}
	}
	return ports, sure && x.complete(kubeNodes)
}

var carrierRange = netip.MustParsePrefix("100.64.0.0/10")

func onInternet(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.IsGlobalUnicast() && !a.IsPrivate() && !carrierRange.Contains(a)
}

func (x *exposure) inbound(kind string) (records []report.Record, _ bool) {
	open, all := x.ways(kind)
	for _, row := range x.g.rows[kind] {
		id := row[0].Value.(string)
		if w, ok := open[id]; ok {
			records = append(records, x.danger(kind, id, w.why, w.ports, nil))
		}
	}
	return records, all
}

// publicWorkloads follows what comes in to what answers it. This is where the
// other questions meet: what someone gets who takes over the container.
func (x *exposure) publicWorkloads() (records []report.Record, all bool) {
	type entry struct {
		through []string
		ports   []string
	}
	found := map[*load]*entry{}
	services := map[string][]string{} // to what leads there
	ports := map[string][]string{}    // by the same
	all = true
	for _, kind := range fronts {
		open, sure := x.ways(kind)
		all = all && sure
		for id, w := range open {
			from := node{kind, id}
			label := strings.TrimPrefix(kind, "kube_") + " " + id
			ports[label] = w.ports
			reached := []string{}
			switch kind {
			case "kube_service":
				reached = []string{id}
			case "kube_ingress":
				reached = texts(x.index[from].Get("services"))
			case "kube_gateway":
				for _, route := range x.g.rows["kube_http_route"] {
					if slices.Contains(texts(route.Get("gateways")), id) {
						reached = append(reached, texts(route.Get("services"))...)
					}
				}
			}
			for _, service := range reached {
				services[service] = add(services[service], label)
			}
		}
	}
	for _, row := range x.g.rows["kube_endpoints"] {
		for _, label := range services[row[0].Value.(string)] {
			for _, pod := range texts(row.Get("pods")) {
				l := x.k.of[pod]
				if l == nil {
					continue
				}
				if found[l] == nil {
					found[l] = &entry{}
				}
				found[l].through, found[l].ports = add(found[l].through, label), add(found[l].ports, ports[label]...)
			}
		}
	}
	for _, l := range x.k.loads {
		if f := found[l]; f != nil {
			records = append(records, x.danger("kube_public_workload", l.id, "reachable from the internet through "+some(f.through), f.ports, l))
		}
	}
	return records, all
}

// some names the first few of a list.
func some(list []string) string {
	const most = 3
	if len(list) > most {
		return fmt.Sprintf("%s and %d more", strings.Join(list[:most], ", "), len(list)-most)
	}
	return strings.Join(list, ", ")
}

// These exist in every cluster, and give access to what a client needs before
// it can sign in.
var plainBindings = []string{"system:public-info-viewer", "system:discovery", "system:basic-user", "kube-public/kubeadm:bootstrap-signer-clusterinfo"}

func (x *exposure) openBindings() (records []report.Record, _ bool) {
	for _, kind := range []string{"kube_cluster_role_binding", "kube_role_binding"} {
		for _, row := range x.g.rows[kind] {
			to := texts(row.Get("open_to"))
			id := row[0].Value.(string)
			if len(to) == 0 || slices.Contains(plainBindings, id) {
				continue
			}
			why := "gives access to everyone who can sign in to the cluster"
			if slices.Contains(to, "anonymous") {
				why = "gives access to everyone who reaches the cluster, without signing in"
			}
			records = append(records, x.danger("kube_binding", id, why, nil, nil))
		}
	}
	return records, true
}

func (x *exposure) admins() (records []report.Record, _ bool) {
	users := map[string][]string{}
	var order []*load
	for _, l := range x.k.loads {
		if users[l.account] == nil {
			order = append(order, l)
		}
		users[l.account] = append(users[l.account], l.id)
	}
	for _, l := range order {
		level, by := x.power(l.account, l.namespace)
		if level != fullAccess && level != allSecrets {
			continue
		}
		what := "may do everything in the cluster"
		if level == allSecrets {
			what = "may read every Secret in the cluster"
		}
		r := x.danger("kube_admin", l.account, fmt.Sprintf("%s through %s, and runs %s", what, by, some(users[l.account])), nil, l)
		for i := range r { // the record is the account, not one of its workloads
			switch r[i].Name {
			case "beyond_baseline":
				r[i].Value = nil
			case "cluster_access":
				r[i].Value = level
			}
		}
		records = append(records, r)
	}
	return records, true
}

func (x *exposure) privileged() (records []report.Record, _ bool) {
	for _, l := range x.k.loads {
		if len(l.beyond) > 0 {
			records = append(records, x.danger("kube_privileged_workload", l.id, "asks for what the baseline level of the Pod Security Standards forbids", nil, l))
		}
	}
	return records, true
}

func (x *exposure) floating() (records []report.Record, _ bool) {
	users := map[string][]string{}
	var order []string
	for _, l := range x.k.loads {
		for _, image := range l.moving {
			if users[image] == nil {
				order = append(order, image)
			}
			users[image] = append(users[image], l.id)
		}
	}
	for _, image := range order {
		records = append(records, x.danger("kube_floating_image", image, "tag latest or none, so it can change without a deploy. Used by "+some(users[image]), nil, nil))
	}
	return records, true
}

func (x *exposure) openNamespaces() (records []report.Record, _ bool) {
	guarded := map[string]bool{}
	for _, row := range x.g.rows["kube_network_policy"] {
		guarded[fmt.Sprint(row.Get("namespace"))] = true
	}
	for _, l := range x.k.loads {
		if !guarded[l.namespace] {
			guarded[l.namespace] = true
			records = append(records, x.danger("kube_open_namespace", l.namespace, "runs pods without any NetworkPolicy, so everything in the cluster may connect to them", nil, nil))
		}
	}
	return records, true
}
