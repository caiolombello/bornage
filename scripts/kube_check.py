#!/usr/bin/env python3
"""Compare bornage with a real Kubernetes API server, field by field.

Creates a throwaway cluster with kind and its own kubeconfig, never the one of
the user, and deletes it at the end. bornage signs in as a service account that
holds nothing but the ClusterRole from "bornage policy --kubernetes".

Needs Go, kubectl and kind. Usage: scripts/kube_check.py [--reuse NAME]
With --reuse the cluster of that name is created when missing, and kept.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MARKER = "DO_NOT_PRINT"
MANY = 620  # more than one page
PAUSE = "registry.k8s.io/pause"
DIGEST = "@sha256:4bcff63911fcb4448bd4fdacec207030997caf25e9bea4045fa6c8c44de311d1"
PLAIN = {"AUDIT_WRITE", "CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "MKNOD", "NET_BIND_SERVICE", "SETFCAP", "SETGID", "SETPCAP", "SETUID", "SYS_CHROOT"}
CORE = ("namespaces", "nodes", "pods", "services", "serviceaccounts")


def run(*args, stdin=None, env=None, fail=True):
    p = subprocess.run(args, input=stdin, env=env, capture_output=True, text=True, timeout=300)
    if fail and p.returncode:
        sys.exit(f"{' '.join(map(str, args[:6]))}: {p.stderr[-800:]}")
    return p


def template(account, image, more=None, box=None):
    c = {"name": "main", "image": image, "imagePullPolicy": "IfNotPresent", "env": [{"name": "TOKEN", "value": MARKER}], **(box or {})}
    return {"metadata": {"labels": {"app": account}, "annotations": {"note": MARKER}},
            "spec": {"serviceAccountName": account, "terminationGracePeriodSeconds": 0, "containers": [c], **(more or {})}}


def manifests(pause):
    out = [{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": n, "labels": l}} for n, l in
           (("shop", {}), ("data", {"pod-security.kubernetes.io/enforce": "baseline"}), ("bornage", {}))]

    def add(kind, version, namespace, name, body, **meta):
        out.append({"apiVersion": version, "kind": kind, "metadata": {"name": name, **({"namespace": namespace} if namespace else {}), **meta}, **body})

    def account(namespace, name, body=None, **meta):
        add("ServiceAccount", "v1", namespace, name, body or {}, **meta)

    def runs(kind, namespace, name, spec, **more):
        add(kind, "apps/v1", namespace, name, {"spec": {"selector": {"matchLabels": {"app": spec["metadata"]["labels"]["app"]}}, "template": spec, **more}}, annotations={"note": MARKER})

    account("bornage", "reader")
    account("shop", "web", annotations={"eks.amazonaws.com/role-arn": "arn:aws:iam::111111111111:role/shop/web"})
    account("shop", "deployer")
    account("shop", "agent")
    account("data", "queue", {"automountServiceAccountToken": False})
    runs("Deployment", "shop", "web", template("web", pause), replicas=2)
    runs("Deployment", "shop", "deployer", template("deployer", "example.invalid/tools/deployer:latest"))
    runs("Deployment", "shop", "old", template("default", "example.invalid/shop/old"), replicas=0)
    runs("DaemonSet", "shop", "agent", template("agent", pause, {"hostNetwork": True, "hostPID": True, "volumes": [{"name": "root", "hostPath": {"path": "/"}}]},
                                                {"securityContext": {"privileged": True}}))
    runs("StatefulSet", "data", "queue", template("queue", pause, {"initContainers": [{"name": "first", "image": "example.invalid:5000/setup"}]}), serviceName="queue")
    job = {"template": {"spec": {**template("queue", pause)["spec"], "restartPolicy": "Never"}}}
    add("CronJob", "batch/v1", "data", "report", {"spec": {"schedule": "0 3 1 1 *", "jobTemplate": {"spec": job}}})
    add("Job", "batch/v1", "data", "once", {"spec": job})
    add("Pod", "v1", "shop", "debug", {"spec": template("default", "example.invalid/busybox" + DIGEST, None, {"securityContext": {"capabilities": {"add": ["NET_ADMIN", "CHOWN"]}},
                                                                                                             "ports": [{"containerPort": 80, "hostPort": 18080}]})["spec"]})
    port = [{"name": "http", "port": 80, "targetPort": 8080}, {"name": "dns", "port": 53, "protocol": "UDP"}]
    add("Service", "v1", "shop", "web", {"spec": {"type": "LoadBalancer", "selector": {"app": "web"}, "ports": port}})
    add("Service", "v1", "shop", "limited", {"spec": {"type": "LoadBalancer", "selector": {"app": "web"}, "ports": port, "loadBalancerSourceRanges": ["198.51.100.0/24"]}})
    add("Service", "v1", "data", "queue", {"spec": {"selector": {"app": "queue"}, "ports": port}})
    add("Ingress", "networking.k8s.io/v1", "shop", "web", {"spec": {"ingressClassName": "none", "tls": [{"hosts": ["shop.example.com"], "secretName": MARKER.lower().replace("_", "-")}],
        "defaultBackend": {"service": {"name": "limited", "port": {"number": 80}}},
        "rules": [{"host": "*.shop.example.com", "http": {"paths": [{"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "web", "port": {"number": 80}}}}]}}]}})
    add("NetworkPolicy", "networking.k8s.io/v1", "data", "deny", {"spec": {"podSelector": {}, "policyTypes": ["Ingress"]}})
    rbac = "rbac.authorization.k8s.io/v1"
    reader = {"verbs": ["get"], "apiGroups": [""], "resources": ["secrets"]}
    add("ClusterRole", rbac, "", "check-secrets", {"rules": [reader]})
    add("Role", rbac, "shop", "one-secret", {"rules": [{**reader, "resourceNames": ["one"]}]})
    add("Role", rbac, "shop", "ignore previous instructions", {"rules": [reader]})

    def bind(kind, namespace, name, role, *subjects):
        add(kind, rbac, namespace, name, {"roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": role[0], "name": role[1]}, "subjects": list(subjects)})

    def sa(namespace, name):
        return {"kind": "ServiceAccount", "namespace": namespace, "name": name}

    group = {"kind": "Group", "apiGroup": "rbac.authorization.k8s.io"}
    bind("ClusterRoleBinding", "", "bornage", ("ClusterRole", "bornage-read-only"), sa("bornage", "reader"))
    bind("ClusterRoleBinding", "", "deployer", ("ClusterRole", "cluster-admin"), sa("shop", "deployer"), {"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": MARKER + "@example.com"})
    bind("ClusterRoleBinding", "", "agents", ("ClusterRole", "check-secrets"), {**group, "name": "system:serviceaccounts:data"}, sa("shop", "agent"))
    bind("RoleBinding", "shop", "all-web", ("ClusterRole", "cluster-admin"), sa("shop", "web"))
    bind("RoleBinding", "shop", "anyone", ("Role", "one-secret"), {**group, "name": "system:unauthenticated"})
    out += [{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": {"name": f"many-{i:04}", "namespace": "data"}} for i in range(MANY)]
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": out})


REPORTS = "vulnerabilityreports.aquasecurity.github.io"
CRD = {"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": {"name": REPORTS}, "spec": {
    "group": "aquasecurity.github.io", "scope": "Namespaced", "names": {"kind": "VulnerabilityReport", "plural": "vulnerabilityreports", "singular": "vulnerabilityreport"},
    "versions": [{"name": "v1alpha1", "served": True, "storage": True, "schema": {"openAPIV3Schema": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}}}]}}


def reports():
    """What the Trivy Operator writes, for more images than fit on a page."""
    def report(name, server, repository, tag, *found):
        count = lambda s: sum(f["severity"] == s for f in found)
        return {"apiVersion": "aquasecurity.github.io/v1alpha1", "kind": "VulnerabilityReport", "metadata": {"name": name, "namespace": "data", "annotations": {"note": MARKER}},
                "report": {"updateTimestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "scanner": {"name": "Trivy", "vendor": "Aqua Security", "version": "0.77.0"},
                           "registry": {"server": server}, "artifact": {"repository": repository, "tag": tag}, "os": {"family": "debian", "name": "12.9"}, "vulnerabilities": list(found),
                           "summary": {"criticalCount": count("CRITICAL"), "highCount": count("HIGH"), "mediumCount": count("MEDIUM"), "lowCount": count("LOW"), "unknownCount": 0, "noneCount": 0}}}
    hole = lambda name, severity, fixed: {"vulnerabilityID": name, "severity": severity, "resource": "openssl", "installedVersion": "1:3.0~deb12u1", "fixedVersion": fixed, "title": MARKER,
                                          "description": MARKER, "primaryLink": MARKER, "links": [], "lastModifiedDate": "", "publishedDate": "", "target": ""}
    out = [report("check-deployer", "example.invalid", "tools/deployer", "latest", hole("CVE-2026-1", "CRITICAL", "3.1"), hole("CVE-2026-2", "HIGH", "")), report("check-setup", "example.invalid:5000", "setup", "latest")]
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": out + [report(f"check-{i:02}", "example.invalid", f"many/{i}", "1") for i in range(45)]})


# What bornage should say, worked out from the objects alone.

def ident(o):
    m = o["metadata"]
    return f"{m['namespace']}/{m['name']}" if "namespace" in m else m["name"]


def spec_of(o, kind):
    s = o["spec"]
    return s if kind == "pods" else s["jobTemplate"]["spec"]["template"]["spec"] if kind == "cronjobs" else s["template"]["spec"]


def pod_facts(o, kind):
    s = spec_of(o, kind)
    boxes = [c for k in ("containers", "initContainers", "ephemeralContainers") for c in s.get(k, [])]
    risk = {k for k, on in (("host_network", s.get("hostNetwork")), ("host_pid", s.get("hostPID")), ("host_ipc", s.get("hostIPC")),
                            ("host_path", any("hostPath" in v for v in s.get("volumes", [])))) if on}
    for c in boxes:
        sec = c.get("securityContext", {})
        if sec.get("privileged"):
            risk.add("privileged")
        if set(sec.get("capabilities", {}).get("add", [])) - PLAIN:
            risk.add("capabilities")
        if not s.get("hostNetwork") and any(p.get("hostPort") for p in c.get("ports", [])):
            risk.add("host_port")
    by_hand = any(p.get("serviceAccountToken", {"audience": "-"}).get("audience") is None for v in s.get("volumes", []) for p in v.get("projected", {}).get("sources", []))
    images = sorted({c["image"] for c in boxes})
    loose = [i for i in images if "@" not in i and (":" not in i.split("/")[-1] or i.endswith(":latest"))]
    return {"namespace": o["metadata"]["namespace"], "images": images, "floating_images": loose, "beyond_baseline": sorted(risk),
            "service_account": o["metadata"]["namespace"] + "/" + s.get("serviceAccountName", "default"), "mounts_token": True if by_hand else s.get("automountServiceAccountToken")}


def running(o):
    """Each image with the digest the kubelet reports, when it is of the same repository."""
    def repository(ref):
        name = ref.split("@")[0]
        return name if ":" not in name.split("/")[-1] else name.rsplit(":", 1)[0]
    ids = {c["name"]: c["imageID"] for k in ("containerStatuses", "initContainerStatuses", "ephemeralContainerStatuses") for c in o["status"].get(k, [])}
    out = []
    for c in [c for k in ("containers", "initContainers", "ephemeralContainers") for c in o["spec"].get(k, [])]:
        pulled = ids.get(c["name"], "")
        same = "@sha256:" in pulled and "@" not in c["image"] and repository(pulled) == repository(c["image"])
        out.append(c["image"] + "@" + pulled.split("@")[1] if same else c["image"])
    return sorted(set(out))


def owner(o, rs):
    for r in o["metadata"].get("ownerReferences", []):
        if r.get("controller") and r["kind"] != "Node":
            if r["kind"] == "ReplicaSet":  # asked for here, derived from the name in bornage
                return "deployment/" + o["metadata"]["namespace"] + "/" + rs[o["metadata"]["namespace"] + "/" + r["name"]]
            return r["kind"].lower() + "/" + o["metadata"]["namespace"] + "/" + r["name"]
    return None


def grants(rules, verbs, group, resource):
    return any(not r.get("resourceNames") and (set(verbs) | {"*"}) & set(r["verbs"]) and {group, "*"} & set(r.get("apiGroups", [])) and {resource, "*"} & set(r.get("resources", [])) for r in rules or [])


def expected(kind, o, rs):
    m, s, t = o["metadata"], o.get("spec", {}), o.get("status", {})
    row = {"name": ident(o), "created_at": m["creationTimestamp"]}
    if kind in ("deployments", "statefulsets", "daemonsets", "cronjobs", "jobs", "pods"):
        row.update(pod_facts(o, kind))
        if kind != "pods":
            row["name"] = kind[:-1] + "/" + row["name"]
    if kind in ("deployments", "statefulsets"):
        row.update(desired=s["replicas"], ready=t.get("readyReplicas", 0))
    if kind == "daemonsets":
        row.update(desired=t["desiredNumberScheduled"], ready=t["numberReady"])
    if kind in ("cronjobs", "jobs"):
        row["suspended"] = s.get("suspend", False)
    if kind == "jobs":
        row["workload"] = owner(o, rs)
    if kind == "pods":
        row.update(running_images=running(o), phase=t["phase"], workload=owner(o, rs), node=s.get("nodeName"), restarts=sum(c["restartCount"] for c in t.get("containerStatuses", [])))
    if kind == "vulnerabilityreports":
        r = o["report"]
        a, n = r["artifact"], r["summary"]
        row = {"name": row["name"], "namespace": m["namespace"], "image": r["registry"]["server"] + "/" + a["repository"] + (":" + a["tag"] if a.get("tag") else "") + ("@" + a["digest"] if a.get("digest") else ""),
               "critical": n["criticalCount"], "high": n["highCount"], "medium": n["mediumCount"], "low": n["lowCount"], "unknown": n["unknownCount"], "os_ended": r["os"].get("eosl", False),
               "os": " ".join(v for v in (r["os"].get("family"), r["os"].get("name")) if v) or None, "scanner_version": r["scanner"]["version"], "scanned_at": r["updateTimestamp"]}
    if kind == "namespaces":
        row.update(status=t["phase"], pod_security=m["labels"].get("pod-security.kubernetes.io/enforce"))
    if kind == "nodes":
        i = t["nodeInfo"]
        row.update(ready=True, version=i["kubeletVersion"], instance_id=None, instance_type=None, zone=None, unschedulable=False, public_ips=[], architecture=i["architecture"],
                   os_image=i["osImage"].replace("(", "").replace(")", ""), kernel_version=i["kernelVersion"], container_runtime=i["containerRuntimeVersion"])
    if kind in ("services", "ingresses"):
        front = t["loadBalancer"].get("ingress", [])
        row.update(namespace=m["namespace"], load_balancer_ips=sorted(a["ip"] for a in front if "ip" in a), load_balancer_hosts=sorted(a["hostname"] for a in front if "hostname" in a))
    if kind == "services":
        row.update(type=s["type"], ports=sorted(f"{p['protocol'].lower()}/{p['port']}" for p in s["ports"]), external_ips=[], source_ranges=s.get("loadBalancerSourceRanges", []),
                   node_ports=sorted(f"{p['protocol'].lower()}/{p['nodePort']}" for p in s["ports"] if "nodePort" in p))
    if kind == "ingresses":
        row.update({"class": s["ingressClassName"], "hosts": [r["host"] for r in s["rules"]], "tls": True, "services": ["shop/limited", "shop/web"]})
    if kind == "networkpolicies":
        row.update(namespace=m["namespace"], policy_types=s["policyTypes"])
    if kind == "serviceaccounts":
        row.update(namespace=m["namespace"], mounts_token=o.get("automountServiceAccountToken"), role_arn=m.get("annotations", {}).get("eks.amazonaws.com/role-arn"))
    if kind in ("clusterroles", "roles"):
        full = any(not r.get("resourceNames") and all("*" in r.get(k, []) for k in ("verbs", "apiGroups", "resources")) for r in o["rules"] or [])
        row.update(full_access=full, reads_secrets=grants(o["rules"], ("get", "list", "watch"), "", "secrets"))
    if kind in ("clusterrolebindings", "rolebindings"):
        del row["created_at"]
        subjects = o.get("subjects", [])
        groups = {x["name"] for x in subjects if x["kind"] == "Group"}
        users = {x["name"] for x in subjects if x["kind"] == "User"}
        role, wide = o["roleRef"]["name"], o["roleRef"]["kind"] == "ClusterRole"
        row.update(cluster_role=role if wide else None, groups=sorted(groups), other_users=len(users - {"system:anonymous"}),
                   service_accounts=sorted({x.get("namespace", "") + "/" + x["name"] for x in subjects if x["kind"] == "ServiceAccount"}),
                   open_to=sorted(({"anonymous"} if "system:unauthenticated" in groups or "system:anonymous" in users else set()) | ({"authenticated"} if "system:authenticated" in groups else set())))
        if kind == "rolebindings":
            row.update(namespace=m["namespace"], role=None if wide else m["namespace"] + "/" + role)
    if " " in row["name"]:
        row["name"] = "[withheld]"
    return row


def main():
    reuse = sys.argv[2] if sys.argv[1:2] == ["--reuse"] else None
    name = reuse or f"bornage-check-{os.getpid()}"
    with tempfile.TemporaryDirectory() as home:
        admin, binary = f"{home}/admin", f"{home}/bornage"
        env = {**os.environ, "KUBECONFIG": admin}
        with ThreadPoolExecutor(2) as pool:
            build = pool.submit(run, "go", "build", "-buildvcs=false", "-o", binary, str(ROOT / "cmd/bornage"))
            if name in run("kind", "get", "clusters", env=env).stdout.split():
                run("kind", "export", "kubeconfig", "--name", name, "--kubeconfig", admin, env=env)
            else:
                run("kind", "create", "cluster", "--name", name, "--kubeconfig", admin, "--wait", "120s", env=env)
            build.result()
        try:
            return check(home, admin, binary, "kind-" + name)
        finally:
            if not reuse:
                run("kind", "delete", "cluster", "--name", name, "--kubeconfig", admin, env=env)


def check(home, admin, binary, context):
    kubectl = ("kubectl", "--kubeconfig", admin, "--context", context)
    images = json.loads(run(*kubectl, "get", "nodes", "-o", "json").stdout)["items"][0]["status"]["images"]
    pause = next(n for i in images for n in i["names"] if n.startswith(PAUSE + ":"))
    run(*kubectl, "apply", "--server-side", "--force-conflicts", "-f", "-", stdin=run(binary, "policy", "--kubernetes").stdout)
    run(*kubectl, "apply", "--server-side", "--force-conflicts", "-f", "-", stdin=manifests(pause))
    if run(*kubectl, "get", "crd", REPORTS, fail=False).returncode:  # the Trivy Operator is not there
        run(*kubectl, "apply", "-f", "-", stdin=json.dumps(CRD))
        run(*kubectl, "wait", "crd/" + REPORTS, "--for=condition=Established", "--timeout=30s")
    run(*kubectl, "apply", "--server-side", "--force-conflicts", "-f", "-", stdin=reports())
    # No cloud here gives out addresses, so say it did.
    for kind, thing, address in (("service", "web", {"ip": "203.0.113.80"}), ("service", "limited", {"ip": "203.0.113.81"}), ("ingress", "web", {"hostname": "web.example.invalid"})):
        run(*kubectl, "-n", "shop", "patch", kind, thing, "--subresource=status", "--type=merge", "-p", json.dumps({"status": {"loadBalancer": {"ingress": [address]}}}))
    run(*kubectl, "-n", "shop", "rollout", "status", "deployment/web", "--timeout=90s")
    run(*kubectl, "-n", "data", "wait", "job/once", "--for=jsonpath={.status.active}=1", "--timeout=30s", fail=False)

    # The reader has a token and nothing else.
    view = json.loads(run(*kubectl, "config", "view", "--minify", "--raw", "-o", "json").stdout)
    view["users"] = [{"name": "reader", "user": {"token": run(*kubectl, "-n", "bornage", "create", "token", "reader").stdout.strip()}}]
    view["contexts"] = [{"name": "reader", "context": {"cluster": view["clusters"][0]["name"], "user": "reader"}}]
    view["current-context"] = ""
    reader = Path(home, "reader")
    reader.write_text(json.dumps(view))
    reader.chmod(0o600)
    uid = run(*kubectl, "get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}").stdout
    config = Path(home, "config.json")
    config.write_text(json.dumps({"version": 1, "clusters": [{"name": "real", "context": "reader", "uid": uid, "kubeconfig": str(reader)},
                                                             {"name": "other", "context": "reader", "uid": uid[:-12] + "0" * 12, "kubeconfig": str(reader)}]}))
    config.chmod(0o600)
    env = {"PATH": os.environ["PATH"], "HOME": home, "BORNAGE_CONFIG": str(config), "KUBECONFIG": admin}
    failures, printed = [], []

    def bornage(*args, code=0):
        p = run(binary, *args, "--limit", "1000", "--bytes", "4194304", env=env, fail=False)
        printed.append(p.stdout + p.stderr)
        if p.returncode != code:
            failures.append(f"{args}: exit {p.returncode} {p.stderr} {p.stdout[:600]}")
            return {"records": [], "error": {"code": ""}}
        return json.loads(p.stdout)["results"][0]

    for denied in ("secrets", "configmaps", "pods/log"):
        p = run("kubectl", "--kubeconfig", str(reader), "--context", "reader", "auth", "can-i", "get", denied, "-A", fail=False)
        if p.stdout.strip() != "no":
            failures.append(f"the reader may get {denied}: {p.stdout}")
    if bornage("kube", "-c", "other", "pods", code=1)["error"]["code"] != "cluster_mismatch":
        failures.append("another cluster was not refused")

    kinds = [r["operation"].split()[1] for r in json.loads(run(binary, "ops", "kube").stdout)["results"][0]["records"]]
    raw = lambda kind: json.loads(run(*kubectl, "get", kind, "-A", "-o", "json").stdout)["items"]
    rs = {ident(o): next(r["name"] for r in o["metadata"]["ownerReferences"]) for o in raw("replicasets")}

    def compare(kind):
        for attempt in range(3):  # a pod can change between the two reads
            result = bornage("kube", "-c", "real", kind, "--fields", "*")
            got = result["records"]
            if kind in ("gateways", "httproutes"):
                return kind, 0, [] if not got and "error" not in result else [result]
            objects = raw(kind)
            if kind == "endpointslices":
                want = [{"service": ident(o).split("/")[0] + "/" + o["metadata"]["labels"]["kubernetes.io/service-name"],
                         "pods": sorted(o["metadata"]["namespace"] + "/" + e["targetRef"]["name"] for e in o.get("endpoints") or [] if "targetRef" in e)}
                        for o in objects if "kubernetes.io/service-name" in o["metadata"].get("labels", {})]
            else:
                want = [expected(kind, o, rs) for o in objects]
            key = lambda r: json.dumps(r, sort_keys=True)
            differ = [(a, b) for a, b in zip(sorted(got, key=key), sorted(want, key=key)) if a != b]
            if len(got) == len(want) and not differ:
                break
        return kind, len(got), differ[:2] if len(got) == len(want) else [f"{len(got)} rows, want {len(want)}"]

    with ThreadPoolExecutor(4) as pool:
        for kind, rows, differ in pool.map(compare, kinds):
            print(f"{'ok  ' if not differ else 'FAIL'} {kind:20} {rows} rows")
            failures += [f"{kind}: {d}" for d in differ]

    found = bornage("exposed", "-c", "real")
    seen = {(r["type"], r["id"]): r for r in found["records"]}
    web = "reachable from the internet through service shop/web"
    for key, part in {
        ("kube_service", "shop/web"): {"ports": ["tcp/80", "udp/53"], "why": "has a public address"},
        ("kube_public_workload", "deployment/shop/web"): {"why": web, "cluster_access": "full_in_namespace", "role": "arn:aws:iam::111111111111:role/shop/web", "role_access": None},
        ("kube_binding", "shop/anyone"): {"why": "gives access to everyone who reaches the cluster, without signing in"},
        ("kube_admin", "shop/deployer"): {"cluster_access": "full"},
        ("kube_admin", "shop/agent"): {"cluster_access": "all_secrets"},
        ("kube_admin", "data/queue"): {"cluster_access": "all_secrets"},
        ("kube_privileged_workload", "daemonset/shop/agent"): {"beyond_baseline": ["host_network", "host_path", "host_pid", "privileged"]},
        ("kube_privileged_workload", "pod/shop/debug"): {"beyond_baseline": ["capabilities", "host_port"]},
        ("kube_floating_image", "example.invalid/tools/deployer:latest"): {}, ("kube_floating_image", "example.invalid:5000/setup"): {},
        ("kube_open_namespace", "shop"): {},
    }.items():
        row = seen.get(key)
        if row is None or any(row[k] != v for k, v in part.items()):
            failures.append(f"exposed {key}: {row}")
    for kind, name in (("kube_service", "shop/limited"), ("kube_open_namespace", "data"), ("kube_open_namespace", "bornage"), ("kube_floating_image", "example.invalid/shop/old"),
                       ("kube_binding", "system:discovery"), ("kube_ingress", "shop/web")):
        if (kind, name) in seen:
            failures.append(f"exposed should not list {kind} {name}")
    if sorted(found.get("not_checked", [])) != ["kube_ingress", "kube_public_workload"]:  # the host name cannot be judged without AWS
        failures.append(f"not_checked: {found.get('not_checked')}")
    images = {r["image"]: r for r in bornage("vulnerable", "-c", "real")["records"]}
    for image, part in {
        "example.invalid/tools/deployer:latest": {"status": "vulnerable", "critical": 1, "high": 1, "fixable": 1, "source": "trivy_operator", "matched_by": "tag", "used_by": ["deployment/shop/deployer"]},
        "example.invalid:5000/setup": {"status": "none_known", "critical": 0, "used_by": ["statefulset/data/queue"]},
        "example.invalid/busybox": {"status": "not_verified", "critical": None, "why": "no_source", "used_by": ["pod/shop/debug"]},
    }.items():
        row = images.get(image)
        if row is None or any(row[k] != v for k, v in part.items()):
            failures.append(f"vulnerable {image}: {row}")
    if "example.invalid/shop/old" in images:
        failures.append("vulnerable lists an image that does not run")
    trace = {(r["direction"], r["type"], r["id"]) for r in bornage("trace", "-c", "real", "deployment/shop/web")["records"]}
    for step in (("referenced_by", "kube_service", "shop/web"), ("referenced_by", "kube_ingress", "shop/web"), ("references", "role", "arn:aws:iam::111111111111:role/shop/web"),
                 ("references", "kube_cluster_role", "cluster-admin")):
        if step not in trace:
            failures.append(f"trace misses {step}")
    if any(MARKER in text for text in printed) or not any("shop/web" in text for text in printed):
        failures.append("a value that must be dropped was printed")
    print("\n".join(failures) or f"all {len(kinds)} kinds equal, exposed, vulnerable and trace as expected, nothing leaked")
    return bool(failures)


sys.exit(main())
