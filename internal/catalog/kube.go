package catalog

import (
	"cmp"
	"encoding/json"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// KubeList is one kind of Kubernetes object, read as a list over all
// namespaces. The path is fixed here, so nothing a cluster or a caller says
// can lead the request to a Secret, a log or a proxy.
type KubeList struct {
	Group    string // API group, empty for the core one
	Version  string
	Resource string
	// Addon marks a kind that a cluster may not know. It then has none.
	Addon bool
	// Page is how many objects to ask for at once, KubePage when zero. It is
	// smaller for a kind whose objects are large.
	Page int
	// rows turns one object into items. Each one decodes into a type that has
	// a place only for what bornage uses. Environment variables, arguments,
	// commands and other annotations have none, so they end there.
	rows func(json.RawMessage) ([]map[string]any, error)
}

// KubePage is how many objects one request asks for.
const KubePage = 500

// Size is how many objects one page has.
func (k *KubeList) Size() int { return cmp.Or(k.Page, KubePage) }

// Path is the request for one page. The token comes from the answer before it.
func (k *KubeList) Path(token string) string {
	path := "/api/" + k.Version
	if k.Group != "" {
		path = "/apis/" + k.Group + "/" + k.Version
	}
	path += "/" + k.Resource + "?limit=" + strconv.Itoa(k.Size())
	if token != "" {
		path += "&continue=" + url.QueryEscape(token)
	}
	return path
}

// Rows decodes one object.
func (k *KubeList) Rows(object json.RawMessage) ([]map[string]any, bool) {
	rows, err := k.rows(object)
	return rows, err == nil
}

func decoded[T any](fn func(T) []map[string]any) func(json.RawMessage) ([]map[string]any, error) {
	return func(raw json.RawMessage) ([]map[string]any, error) {
		var v T
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, err
		}
		return fn(v), nil
	}
}

func one[T any](fn func(T) map[string]any) func(json.RawMessage) ([]map[string]any, error) {
	return decoded(func(v T) []map[string]any { return []map[string]any{fn(v)} })
}

// Labels and annotations are read by exact name. An annotation can hold the
// whole manifest, with the values of environment variables in it.
type meta struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Created   string `json:"creationTimestamp"`
	Labels    struct {
		Hash         string `json:"pod-template-hash"`
		PodSecurity  string `json:"pod-security.kubernetes.io/enforce"`
		InstanceType string `json:"node.kubernetes.io/instance-type"`
		Zone         string `json:"topology.kubernetes.io/zone"`
		Service      string `json:"kubernetes.io/service-name"`
	} `json:"labels"`
	Annotations struct {
		Role   string `json:"eks.amazonaws.com/role-arn"`
		Ranges string `json:"service.beta.kubernetes.io/load-balancer-source-ranges"`
	} `json:"annotations"`
	Owners []owner `json:"ownerReferences"`
}

type owner struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Controller bool   `json:"controller"`
}

func (m meta) id() string { return m.Namespace + "/" + m.Name }

func (m meta) controller() owner {
	for _, o := range m.Owners {
		if o.Controller {
			return o
		}
	}
	return owner{}
}

// workload names what runs a pod. A ReplicaSet stands for its Deployment,
// whose name it carries followed by the hash that also labels the pod.
func (m meta) workload() any {
	o := m.controller()
	if o.Name == "" || o.Kind == "Node" { // runs by itself, or straight from a file on the node
		return nil
	}
	if name, ok := strings.CutSuffix(o.Name, "-"+m.Labels.Hash); ok && o.Kind == "ReplicaSet" && m.Labels.Hash != "" {
		return "deployment/" + m.Namespace + "/" + name
	}
	return strings.ToLower(o.Kind) + "/" + m.Namespace + "/" + o.Name
}

type container struct {
	Name  string `json:"name"`
	Image string `json:"image"`
	Ports []struct {
		HostPort int `json:"hostPort"`
	} `json:"ports"`
	Security *struct {
		Privileged   bool `json:"privileged"`
		Capabilities struct {
			Add []string `json:"add"`
		} `json:"capabilities"`
		Windows windows `json:"windowsOptions"`
	} `json:"securityContext"`
}

// started is what the kubelet says about one container of a pod.
type started struct {
	Name     string `json:"name"`
	ImageID  string `json:"imageID"`
	Restarts int    `json:"restartCount"`
}

// running names every image of a pod together with the digest of what was
// pulled for it. The digest is left out when the node reports none, or one of
// another repository, which happens when an image was loaded by hand.
func (s podSpec) running(state []started) []any {
	digests := map[string]string{}
	for _, c := range state {
		digests[c.Name] = c.ImageID
	}
	var out []string
	for _, c := range s.all() {
		image := ParseImage(c.Image)
		if id := ParseImage(strings.TrimPrefix(digests[c.Name], "docker-pullable://")); image.Digest == "" && id.Digest != "" && id.Repository() == image.Repository() {
			c.Image += "@" + id.Digest
		}
		out = append(out, c.Image)
	}
	return list(out)
}

type windows struct {
	HostProcess bool `json:"hostProcess"`
}

type podSpec struct {
	Node           string `json:"nodeName"`
	ServiceAccount string `json:"serviceAccountName"`
	MountsToken    *bool  `json:"automountServiceAccountToken"`
	HostNetwork    bool   `json:"hostNetwork"`
	HostPID        bool   `json:"hostPID"`
	HostIPC        bool   `json:"hostIPC"`
	Security       struct {
		Windows windows `json:"windowsOptions"`
	} `json:"securityContext"`
	Containers []container `json:"containers"`
	Init       []container `json:"initContainers"`
	Ephemeral  []container `json:"ephemeralContainers"`
	Volumes    []struct {
		HostPath  *struct{} `json:"hostPath"`
		Projected struct {
			Sources []struct {
				Token *struct {
					Audience string `json:"audience"`
				} `json:"serviceAccountToken"`
			} `json:"sources"`
		} `json:"projected"`
	} `json:"volumes"`
}

func (s podSpec) all() []container { return slices.Concat(s.Init, s.Containers, s.Ephemeral) }

// What the baseline level of the Pod Security Standards does not mind.
var plainCapabilities = []string{"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}

var baselineRules = []string{"capabilities", "host_ipc", "host_network", "host_path", "host_pid", "host_port", "host_process", "privileged"}

// beyondBaseline names what the pod asks for that the baseline level of the
// Pod Security Standards forbids, because it can lead out of the container.
func (s podSpec) beyondBaseline() []any {
	found := map[string]bool{"host_network": s.HostNetwork, "host_pid": s.HostPID, "host_ipc": s.HostIPC, "host_process": s.Security.Windows.HostProcess}
	for _, v := range s.Volumes {
		found["host_path"] = found["host_path"] || v.HostPath != nil
	}
	for _, c := range s.all() {
		for _, p := range c.Ports {
			// With the network of the node, every port is one of the node.
			found["host_port"] = found["host_port"] || (p.HostPort != 0 && !s.HostNetwork)
		}
		if c.Security == nil {
			continue
		}
		found["privileged"] = found["privileged"] || c.Security.Privileged
		found["host_process"] = found["host_process"] || c.Security.Windows.HostProcess
		for _, name := range c.Security.Capabilities.Add {
			name = strings.TrimPrefix(strings.ToUpper(name), "CAP_")
			found["capabilities"] = found["capabilities"] || !slices.Contains(plainCapabilities, name)
		}
	}
	out := []any{}
	for _, name := range baselineRules {
		if found[name] {
			out = append(out, name)
		}
	}
	return out
}

// floating tells whether an image reference can mean another image tomorrow
// without anyone asking for it: tag latest, or no tag, and no digest.
func floating(image string) bool {
	if strings.Contains(image, "@") {
		return false
	}
	_, tag, tagged := strings.Cut(image[strings.LastIndex(image, "/")+1:], ":")
	return !tagged || tag == "latest"
}

// token tells whether the pod gets credentials for the cluster: true when it
// has or asks for them, nil when it leaves that to the service account. A token
// for another audience, such as the one for IAM, does not open the cluster.
func (s podSpec) token() any {
	for _, v := range s.Volumes {
		for _, from := range v.Projected.Sources {
			if from.Token != nil && from.Token.Audience == "" {
				return true
			}
		}
	}
	return truth(s.MountsToken)
}

// into adds what a pod or the template of one says about itself.
func (s podSpec) into(row map[string]any, namespace string) map[string]any {
	var images, moving []string
	for _, c := range s.all() {
		images = append(images, c.Image)
		if floating(c.Image) {
			moving = append(moving, c.Image)
		}
	}
	account := s.ServiceAccount
	if account == "" {
		account = "default"
	}
	row["images"], row["floating_images"] = list(images), list(moving)
	row["service_account"] = namespace + "/" + account
	row["mounts_token"] = s.token()
	row["beyond_baseline"] = s.beyondBaseline()
	return row
}

func list(values []string) []any {
	out := make([]any, 0, len(values))
	for _, v := range values {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func addresses(values []string) []any {
	return list(slices.DeleteFunc(slices.Clone(values), func(v string) bool {
		a, err := netip.ParseAddr(v)
		return err != nil || a.Zone() != ""
	}))
}

func truth(v *bool) any {
	if v == nil {
		return nil
	}
	return *v
}

func count(n int) json.Number { return json.Number(strconv.Itoa(n)) }

func templateFields(more ...Field) []Field {
	return append(append([]Field{
		{Name: "name", Kind: Label, Default: true},
		{Name: "namespace", Kind: Label, Ref: "kube_namespace"}},
		more...),
		Field{Name: "images", Kind: Label, List: true, Default: true},
		Field{Name: "floating_images", Kind: Label, List: true},
		Field{Name: "service_account", Kind: Label, Ref: "kube_service_account", Default: true},
		Field{Name: "mounts_token", Kind: Bool},
		Field{Name: "beyond_baseline", Kind: Slug, List: true, Default: true, Enum: baselineRules},
		Field{Name: "created_at", Kind: Time})
}

// workloads describes a kind that keeps pods running from a template.
func workloads(kind, resource, group string, more ...Field) Op {
	type object struct {
		Meta meta `json:"metadata"`
		Spec struct {
			Replicas *int `json:"replicas"`
			Suspend  bool `json:"suspend"`
			Template struct {
				Spec podSpec `json:"spec"`
			} `json:"template"`
			Job struct {
				Spec struct {
					Template struct {
						Spec podSpec `json:"spec"`
					} `json:"template"`
				} `json:"spec"`
			} `json:"jobTemplate"`
		} `json:"spec"`
		Status struct {
			Ready     int `json:"readyReplicas"`
			Desired   int `json:"desiredNumberScheduled"`
			Available int `json:"numberReady"`
		} `json:"status"`
	}
	return Op{Service: "kube", Command: resource, Node: "kube_" + kind, Extends: "kube_workload",
		Fields: templateFields(more...),
		Kube: &KubeList{Group: group, Version: "v1", Resource: resource, rows: one(func(o object) map[string]any {
			row := map[string]any{"name": kind + "/" + o.Meta.id(), "namespace": o.Meta.Namespace, "created_at": o.Meta.Created, "suspended": o.Spec.Suspend}
			spec := o.Spec.Template.Spec
			switch kind {
			case "daemonset":
				row["desired"], row["ready"] = count(o.Status.Desired), count(o.Status.Available)
			case "deployment", "statefulset":
				desired := 1 // what Kubernetes takes when it is not set
				if o.Spec.Replicas != nil {
					desired = *o.Spec.Replicas
				}
				row["desired"], row["ready"] = count(desired), count(o.Status.Ready)
			case "cronjob":
				spec = o.Spec.Job.Spec.Template.Spec
			case "job":
				row["workload"] = o.Meta.workload()
			}
			return spec.into(row, o.Meta.Namespace)
		})},
	}
}

var replicas = []Field{{Name: "desired", Kind: Number, Default: true}, {Name: "ready", Kind: Number, Default: true}}

// address splits what a load balancer or gateway answers on.
type address struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
}

type front struct {
	Balancer struct {
		Ingress []address `json:"ingress"`
	} `json:"loadBalancer"`
}

func (f front) into(row map[string]any) {
	var ips, hosts []string
	for _, a := range f.Balancer.Ingress {
		ips, hosts = append(ips, a.IP), append(hosts, strings.ToLower(a.Hostname))
	}
	row["load_balancer_ips"], row["load_balancer_hosts"] = addresses(ips), list(hosts)
}

var frontFields = []Field{
	{Name: "load_balancer_hosts", Kind: Label, List: true, Default: true},
	{Name: "load_balancer_ips", Kind: IP, List: true, Default: true},
}

// ranges normalizes address ranges. What does not parse is ignored by the
// cloud providers as well.
func ranges(values []string) []any {
	out := []any{}
	for _, v := range values {
		if p, err := netip.ParsePrefix(strings.TrimSpace(v)); err == nil {
			out = append(out, p.Masked().String())
		}
	}
	return out
}

type backend struct {
	Service struct {
		Name string `json:"name"`
	} `json:"service"`
}

type subject struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

// grants describes who a binding gives something to. Users are only counted,
// because their names are often the addresses of people.
func grants(row map[string]any, namespace string, subjects []subject) {
	accounts, groups, everyone := []any{}, []any{}, []any{}
	users := 0
	add := func(id string) { accounts = append(accounts, id) }
	for _, s := range subjects {
		switch s.Kind {
		case "ServiceAccount":
			if s.Namespace == "" {
				s.Namespace = namespace
			}
			add(s.Namespace + "/" + s.Name)
		case "Group":
			switch s.Name {
			case "system:unauthenticated":
				everyone = append(everyone, "anonymous")
			case "system:authenticated":
				everyone = append(everyone, "authenticated")
			}
			groups = append(groups, s.Name)
		case "User":
			if id, ok := strings.CutPrefix(s.Name, "system:serviceaccount:"); ok && strings.Count(id, ":") == 1 {
				add(strings.Replace(id, ":", "/", 1))
			} else if s.Name == "system:anonymous" {
				everyone = append(everyone, "anonymous")
			} else {
				users++
			}
		}
	}
	row["service_accounts"], row["groups"], row["open_to"], row["other_users"] = accounts, groups, everyone, count(users)
}

func bindings(resource, node string) Op {
	type object struct {
		Meta     meta      `json:"metadata"`
		Subjects []subject `json:"subjects"`
		Role     struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
		} `json:"roleRef"`
	}
	fields := []Field{
		{Name: "name", Kind: Label, Default: true},
		{Name: "cluster_role", Kind: Label, Ref: "kube_cluster_role", Default: true},
		{Name: "service_accounts", Kind: Label, List: true, Ref: "kube_service_account", Part: true, Default: true},
		{Name: "groups", Kind: Label, List: true, Default: true},
		{Name: "other_users", Kind: Number, Default: true},
		{Name: "open_to", Kind: Slug, List: true, Enum: []string{"anonymous", "authenticated"}},
	}
	scoped := resource == "rolebindings"
	if scoped {
		fields = slices.Insert(fields, 1, Field{Name: "namespace", Kind: Label, Ref: "kube_namespace"}, Field{Name: "role", Kind: Label, Ref: "kube_role", Default: true})
	}
	return Op{Service: "kube", Command: resource, Node: node, Fields: fields,
		Kube: &KubeList{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: resource, rows: one(func(o object) map[string]any {
			row := map[string]any{"name": o.Meta.Name}
			if scoped {
				row["name"], row["namespace"], row["role"] = o.Meta.id(), o.Meta.Namespace, nil
			}
			row["cluster_role"] = nil
			if o.Role.Kind == "ClusterRole" {
				row["cluster_role"] = o.Role.Name
			} else {
				row["role"] = o.Meta.Namespace + "/" + o.Role.Name
			}
			grants(row, o.Meta.Namespace, o.Subjects)
			return row
		})},
	}
}

func roles(resource, node string) Op {
	type object struct {
		Meta  meta `json:"metadata"`
		Rules []struct {
			Verbs     []string `json:"verbs"`
			Groups    []string `json:"apiGroups"`
			Resources []string `json:"resources"`
			Names     []string `json:"resourceNames"`
		} `json:"rules"`
	}
	return Op{Service: "kube", Command: resource, Node: node,
		Fields: []Field{
			{Name: "name", Kind: Label, Default: true},
			{Name: "full_access", Kind: Bool, Default: true},
			{Name: "reads_secrets", Kind: Bool, Default: true},
			{Name: "created_at", Kind: Time},
		},
		Kube: &KubeList{Group: "rbac.authorization.k8s.io", Version: "v1", Resource: resource, rows: one(func(o object) map[string]any {
			row := map[string]any{"name": o.Meta.Name, "created_at": o.Meta.Created, "full_access": false, "reads_secrets": false}
			if resource == "roles" {
				row["name"] = o.Meta.id()
			}
			has := func(list []string, any ...string) bool {
				return slices.ContainsFunc(list, func(s string) bool { return s == "*" || slices.Contains(any, s) })
			}
			for _, r := range o.Rules {
				if len(r.Names) > 0 {
					continue
				}
				if has(r.Verbs) && has(r.Groups) && has(r.Resources) {
					row["full_access"] = true
				}
				if has(r.Verbs, "get", "list", "watch") && has(r.Groups, "") && has(r.Resources, "secrets") {
					row["reads_secrets"] = true
				}
			}
			return row
		})},
	}
}

var providerInstance = regexp.MustCompile(`^aws:///[a-z0-9-]+/(i-(?:[0-9a-f]{8}|[0-9a-f]{17}))$`)

const (
	gateways = "gateway.networking.k8s.io"
	inPod    = "kube_pod"
)

// Kube is what bornage may read from a cluster. The same rule applies as for
// Ops: a change here is a security change. Secrets and ConfigMaps stay out.
var Kube = []Op{
	{
		Service: "kube", Command: "namespaces", Node: "kube_namespace",
		Fields: []Field{
			{Name: "name", Kind: Label, Default: true},
			{Name: "status", Kind: Slug, Default: true},
			{Name: "pod_security", Kind: Slug, Default: true, Enum: []string{"privileged", "baseline", "restricted"}},
			{Name: "created_at", Kind: Time, Default: true},
		},
		Kube: &KubeList{Version: "v1", Resource: "namespaces", rows: one(func(o struct {
			Meta   meta `json:"metadata"`
			Status struct {
				Phase string `json:"phase"`
			} `json:"status"`
		}) map[string]any {
			return map[string]any{"name": o.Meta.Name, "status": o.Status.Phase, "pod_security": o.Meta.Labels.PodSecurity, "created_at": o.Meta.Created}
		})},
	},
	{
		Service: "kube", Command: "nodes", Node: "kube_node",
		Fields: []Field{
			{Name: "name", Kind: Label, Default: true},
			{Name: "ready", Kind: Bool, Default: true},
			{Name: "version", Kind: Label, Default: true},
			{Name: "instance_id", Kind: ID, Ref: "instance", Default: true},
			{Name: "instance_type", Kind: Slug, Default: true},
			{Name: "zone", Kind: Slug},
			{Name: "unschedulable", Kind: Bool},
			{Name: "public_ips", Kind: IP, List: true},
			{Name: "os_image", Kind: Text},
			{Name: "kernel_version", Kind: Label},
			{Name: "container_runtime", Kind: Label},
			{Name: "architecture", Kind: Slug},
			{Name: "created_at", Kind: Time},
		},
		Kube: &KubeList{Version: "v1", Resource: "nodes", rows: one(func(o struct {
			Meta meta `json:"metadata"`
			Spec struct {
				Provider      string `json:"providerID"`
				Unschedulable bool   `json:"unschedulable"`
			} `json:"spec"`
			Status struct {
				Conditions []struct {
					Type   string `json:"type"`
					Status string `json:"status"`
				} `json:"conditions"`
				Addresses []struct {
					Type    string `json:"type"`
					Address string `json:"address"`
				} `json:"addresses"`
				Info struct {
					Kubelet      string `json:"kubeletVersion"`
					OS           string `json:"osImage"`
					Kernel       string `json:"kernelVersion"`
					Runtime      string `json:"containerRuntimeVersion"`
					Architecture string `json:"architecture"`
				} `json:"nodeInfo"`
			} `json:"status"`
		}) map[string]any {
			i := o.Status.Info
			row := map[string]any{"name": o.Meta.Name, "ready": false, "version": i.Kubelet, "instance_id": nil, "instance_type": o.Meta.Labels.InstanceType,
				"zone": o.Meta.Labels.Zone, "unschedulable": o.Spec.Unschedulable, "os_image": strings.NewReplacer("(", "", ")", "").Replace(i.OS),
				"kernel_version": i.Kernel, "container_runtime": i.Runtime, "architecture": i.Architecture, "created_at": o.Meta.Created}
			if m := providerInstance.FindStringSubmatch(o.Spec.Provider); m != nil {
				row["instance_id"] = m[1]
			}
			for _, c := range o.Status.Conditions {
				if c.Type == "Ready" {
					row["ready"] = c.Status == "True"
				}
			}
			var public []string
			for _, a := range o.Status.Addresses {
				if a.Type == "ExternalIP" {
					public = append(public, a.Address)
				}
			}
			row["public_ips"] = addresses(public)
			return row
		})},
	},
	workloads("deployment", "deployments", "apps", replicas...),
	workloads("statefulset", "statefulsets", "apps", replicas...),
	workloads("daemonset", "daemonsets", "apps", replicas...),
	workloads("cronjob", "cronjobs", "batch", Field{Name: "suspended", Kind: Bool, Default: true}),
	workloads("job", "jobs", "batch", Field{Name: "suspended", Kind: Bool}, Field{Name: "workload", Kind: Label, Ref: "kube_workload", Part: true, Default: true}),
	{
		Service: "kube", Command: "pods", Node: inPod,
		Fields: templateFields(
			Field{Name: "phase", Kind: Slug, Default: true, Enum: []string{"Pending", "Running", "Succeeded", "Failed", "Unknown"}},
			Field{Name: "workload", Kind: Label, Ref: "kube_workload", Part: true, Default: true},
			Field{Name: "node", Kind: Label, Ref: "kube_node"},
			Field{Name: "running_images", Kind: Label, List: true},
			Field{Name: "restarts", Kind: Number}),
		Kube: &KubeList{Version: "v1", Resource: "pods", rows: one(func(o struct {
			Meta   meta    `json:"metadata"`
			Spec   podSpec `json:"spec"`
			Status struct {
				Phase      string    `json:"phase"`
				Containers []started `json:"containerStatuses"`
				Init       []started `json:"initContainerStatuses"`
				Ephemeral  []started `json:"ephemeralContainerStatuses"`
			} `json:"status"`
		}) map[string]any {
			restarts := 0
			for _, c := range o.Status.Containers {
				restarts += c.Restarts
			}
			return o.Spec.into(map[string]any{"name": o.Meta.id(), "namespace": o.Meta.Namespace, "phase": o.Status.Phase, "workload": o.Meta.workload(),
				"node": o.Spec.Node, "restarts": count(restarts), "running_images": o.Spec.running(slices.Concat(o.Status.Containers, o.Status.Init, o.Status.Ephemeral)), "created_at": o.Meta.Created}, o.Meta.Namespace)
		})},
	},
	{
		Service: "kube", Command: "services", Node: "kube_service",
		Fields: append(append([]Field{
			{Name: "name", Kind: Label, Default: true},
			{Name: "namespace", Kind: Label, Ref: "kube_namespace"},
			{Name: "type", Kind: Slug, Default: true, Enum: []string{"ClusterIP", "NodePort", "LoadBalancer", "ExternalName"}},
			{Name: "ports", Kind: Slug, List: true, Default: true},
			{Name: "node_ports", Kind: Slug, List: true}}, frontFields...),
			Field{Name: "external_ips", Kind: IP, List: true},
			Field{Name: "source_ranges", Kind: CIDR, List: true},
			Field{Name: "created_at", Kind: Time}),
		Kube: &KubeList{Version: "v1", Resource: "services", rows: one(func(o struct {
			Meta meta `json:"metadata"`
			Spec struct {
				Type     string   `json:"type"`
				External []string `json:"externalIPs"`
				Ranges   []string `json:"loadBalancerSourceRanges"`
				Ports    []struct {
					Protocol string `json:"protocol"`
					Port     int    `json:"port"`
					NodePort int    `json:"nodePort"`
				} `json:"ports"`
			} `json:"spec"`
			Status front `json:"status"`
		}) map[string]any {
			var ports, onNode []string
			for _, p := range o.Spec.Ports {
				protocol := strings.ToLower(p.Protocol) + "/"
				ports = append(ports, protocol+strconv.Itoa(p.Port))
				if p.NodePort != 0 {
					onNode = append(onNode, protocol+strconv.Itoa(p.NodePort))
				}
			}
			from := o.Spec.Ranges
			if len(from) == 0 && o.Meta.Annotations.Ranges != "" {
				from = strings.Split(o.Meta.Annotations.Ranges, ",")
			}
			row := map[string]any{"name": o.Meta.id(), "namespace": o.Meta.Namespace, "type": o.Spec.Type, "ports": list(ports), "node_ports": list(onNode),
				"external_ips": addresses(o.Spec.External), "source_ranges": ranges(from), "created_at": o.Meta.Created}
			o.Status.into(row)
			return row
		})},
	},
	{
		// The controller of Kubernetes matches the selector of a Service. This
		// is its answer, so bornage needs no labels.
		Service: "kube", Command: "endpointslices", Node: "kube_endpoints", Extends: "kube_service",
		Fields: []Field{
			{Name: "service", Kind: Label, Default: true},
			{Name: "pods", Kind: Label, List: true, Ref: inPod, Default: true},
		},
		Kube: &KubeList{Group: "discovery.k8s.io", Version: "v1", Resource: "endpointslices", rows: decoded(func(o struct {
			Meta      meta `json:"metadata"`
			Endpoints []struct {
				Target struct {
					Kind string `json:"kind"`
					Name string `json:"name"`
				} `json:"targetRef"`
			} `json:"endpoints"`
		}) []map[string]any {
			if o.Meta.Labels.Service == "" {
				return nil
			}
			pods := []any{}
			for _, e := range o.Endpoints {
				if e.Target.Kind == "Pod" {
					pods = append(pods, o.Meta.Namespace+"/"+e.Target.Name)
				}
			}
			return []map[string]any{{"service": o.Meta.Namespace + "/" + o.Meta.Labels.Service, "pods": pods}}
		})},
	},
	{
		Service: "kube", Command: "ingresses", Node: "kube_ingress",
		Fields: append([]Field{
			{Name: "name", Kind: Label, Default: true},
			{Name: "namespace", Kind: Label, Ref: "kube_namespace"},
			{Name: "class", Kind: Label, Default: true},
			{Name: "hosts", Kind: Label, List: true, Default: true},
			{Name: "tls", Kind: Bool, Default: true},
			{Name: "services", Kind: Label, List: true, Ref: "kube_service", Default: true},
			{Name: "created_at", Kind: Time}}, frontFields...),
		Kube: &KubeList{Group: "networking.k8s.io", Version: "v1", Resource: "ingresses", rows: one(func(o struct {
			Meta meta `json:"metadata"`
			Spec struct {
				Class   string     `json:"ingressClassName"`
				Default backend    `json:"defaultBackend"`
				TLS     []struct{} `json:"tls"`
				Rules   []struct {
					Host string `json:"host"`
					HTTP struct {
						Paths []struct {
							Backend backend `json:"backend"`
						} `json:"paths"`
					} `json:"http"`
				} `json:"rules"`
			} `json:"spec"`
			Status front `json:"status"`
		}) map[string]any {
			var hosts, services []string
			add := func(b backend) {
				if b.Service.Name != "" {
					services = append(services, o.Meta.Namespace+"/"+b.Service.Name)
				}
			}
			add(o.Spec.Default)
			for _, r := range o.Spec.Rules {
				hosts = append(hosts, r.Host)
				for _, p := range r.HTTP.Paths {
					add(p.Backend)
				}
			}
			row := map[string]any{"name": o.Meta.id(), "namespace": o.Meta.Namespace, "class": o.Spec.Class, "hosts": list(hosts),
				"tls": len(o.Spec.TLS) > 0, "services": list(services), "created_at": o.Meta.Created}
			o.Status.into(row)
			return row
		})},
	},
	{
		Service: "kube", Command: "gateways", Node: "kube_gateway",
		Fields: append([]Field{
			{Name: "name", Kind: Label, Default: true},
			{Name: "namespace", Kind: Label, Ref: "kube_namespace"},
			{Name: "class", Kind: Label, Default: true},
			{Name: "ports", Kind: Slug, List: true, Default: true},
			{Name: "created_at", Kind: Time}}, frontFields...),
		Kube: &KubeList{Group: gateways, Version: "v1", Resource: "gateways", Addon: true, rows: one(func(o struct {
			Meta meta `json:"metadata"`
			Spec struct {
				Class     string `json:"gatewayClassName"`
				Listeners []struct {
					Port     int    `json:"port"`
					Protocol string `json:"protocol"`
				} `json:"listeners"`
			} `json:"spec"`
			Status struct {
				Addresses []struct {
					Type  string `json:"type"`
					Value string `json:"value"`
				} `json:"addresses"`
			} `json:"status"`
		}) map[string]any {
			var ports []string
			for _, l := range o.Spec.Listeners {
				protocol := "tcp/"
				if l.Protocol == "UDP" {
					protocol = "udp/"
				}
				ports = append(ports, protocol+strconv.Itoa(l.Port))
			}
			var status front
			for _, a := range o.Status.Addresses {
				if a.Type == "Hostname" {
					status.Balancer.Ingress = append(status.Balancer.Ingress, address{Hostname: a.Value})
				} else if _, err := netip.ParseAddr(a.Value); err == nil {
					status.Balancer.Ingress = append(status.Balancer.Ingress, address{IP: a.Value})
				}
			}
			row := map[string]any{"name": o.Meta.id(), "namespace": o.Meta.Namespace, "class": o.Spec.Class, "ports": list(ports), "created_at": o.Meta.Created}
			status.into(row)
			return row
		})},
	},
	{
		Service: "kube", Command: "httproutes", Node: "kube_http_route",
		Fields: []Field{
			{Name: "name", Kind: Label, Default: true},
			{Name: "namespace", Kind: Label, Ref: "kube_namespace"},
			{Name: "hosts", Kind: Label, List: true, Default: true},
			{Name: "gateways", Kind: Label, List: true, Ref: "kube_gateway", Part: true, Default: true},
			{Name: "services", Kind: Label, List: true, Ref: "kube_service", Default: true},
			{Name: "created_at", Kind: Time},
		},
		Kube: &KubeList{Group: gateways, Version: "v1", Resource: "httproutes", Addon: true, rows: one(func(o struct {
			Meta meta `json:"metadata"`
			Spec struct {
				Hosts   []string    `json:"hostnames"`
				Parents []reference `json:"parentRefs"`
				Rules   []struct {
					Backends []reference `json:"backendRefs"`
				} `json:"rules"`
			} `json:"spec"`
		}) map[string]any {
			var parents, services []string
			for _, p := range o.Spec.Parents {
				parents = append(parents, p.id("Gateway", o.Meta.Namespace))
			}
			for _, r := range o.Spec.Rules {
				for _, b := range r.Backends {
					services = append(services, b.id("Service", o.Meta.Namespace))
				}
			}
			return map[string]any{"name": o.Meta.id(), "namespace": o.Meta.Namespace, "hosts": list(o.Spec.Hosts), "gateways": list(parents),
				"services": list(services), "created_at": o.Meta.Created}
		})},
	},
	{
		Service: "kube", Command: "networkpolicies", Node: "kube_network_policy",
		Fields: []Field{
			{Name: "name", Kind: Label, Default: true},
			{Name: "namespace", Kind: Label, Ref: "kube_namespace", Part: true, Default: true},
			{Name: "policy_types", Kind: Slug, List: true, Default: true, Enum: []string{"Ingress", "Egress"}},
			{Name: "created_at", Kind: Time},
		},
		Kube: &KubeList{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies", rows: one(func(o struct {
			Meta meta `json:"metadata"`
			Spec struct {
				Types []string `json:"policyTypes"`
			} `json:"spec"`
		}) map[string]any {
			return map[string]any{"name": o.Meta.id(), "namespace": o.Meta.Namespace, "policy_types": list(o.Spec.Types), "created_at": o.Meta.Created}
		})},
	},
	{
		Service: "kube", Command: "serviceaccounts", Node: "kube_service_account",
		Fields: []Field{
			{Name: "name", Kind: Label, Default: true},
			{Name: "namespace", Kind: Label, Ref: "kube_namespace"},
			{Name: "mounts_token", Kind: Bool, Default: true},
			{Name: "role_arn", Kind: Label, Default: true},
			{Name: "created_at", Kind: Time},
		},
		Kube: &KubeList{Version: "v1", Resource: "serviceaccounts", rows: one(func(o struct {
			Meta        meta  `json:"metadata"`
			MountsToken *bool `json:"automountServiceAccountToken"`
		}) map[string]any {
			return map[string]any{"name": o.Meta.id(), "namespace": o.Meta.Namespace, "mounts_token": truth(o.MountsToken), "role_arn": o.Meta.Annotations.Role, "created_at": o.Meta.Created}
		})},
	},
	roles("clusterroles", "kube_cluster_role"),
	roles("roles", "kube_role"),
	bindings("clusterrolebindings", "kube_cluster_role_binding"),
	bindings("rolebindings", "kube_role_binding"),
	reports,
}

type reference struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

// id is empty for a reference to another kind.
func (r reference) id(kind, namespace string) string {
	if (r.Kind != "" && r.Kind != kind) || r.Name == "" {
		return ""
	}
	if r.Namespace != "" {
		namespace = r.Namespace
	}
	return namespace + "/" + r.Name
}

// Reports are what the Trivy Operator leaves in a cluster, one for each
// container of a workload.
const Reports = "kube vulnerabilityreports"

// FindKube looks up a kind by the name of its operation, such as "kube pods".
func FindKube(name string) *Op {
	for i := range Kube {
		if Kube[i].Name() == name {
			return &Kube[i]
		}
	}
	return nil
}

// ClusterRole renders the least that a reader of the cluster needs: to list
// each kind, and nothing else. JSON is a manifest that kubectl accepts.
func ClusterRole() ([]byte, error) {
	type rule struct {
		Groups    []string `json:"apiGroups"`
		Resources []string `json:"resources"`
		Verbs     []string `json:"verbs"`
	}
	var rules []rule
	for i := range Kube {
		k := Kube[i].Kube
		at := slices.IndexFunc(rules, func(r rule) bool { return r.Groups[0] == k.Group })
		if at < 0 {
			at, rules = len(rules), append(rules, rule{Groups: []string{k.Group}, Verbs: []string{"list"}})
		}
		rules[at].Resources = append(rules[at].Resources, k.Resource)
	}
	data, err := json.MarshalIndent(struct {
		Version string            `json:"apiVersion"`
		Kind    string            `json:"kind"`
		Meta    map[string]string `json:"metadata"`
		Rules   []rule            `json:"rules"`
	}{"rbac.authorization.k8s.io/v1", "ClusterRole", map[string]string{"name": "bornage-read-only"}, rules}, "", "  ")
	return append(data, '\n'), err
}
