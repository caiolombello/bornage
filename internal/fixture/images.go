package fixture

import (
	"encoding/json"
	"strings"
)

// Registry is the private one of the lab account.
const Registry = "111111111111.dkr.ecr.us-east-1.amazonaws.com"

// Scanned is when everything in this file was examined.
const Scanned = "2026-10-05T06:00:00Z"

func finding(id, severity, name, installed, fixed string) obj {
	return obj{"vulnerabilityID": id, "severity": severity, "resource": name, "installedVersion": installed, "fixedVersion": fixed,
		"title": Secret, "description": Secret, "primaryLink": "https://" + Secret, "links": list{}, "target": Secret, "score": 9.8, "class": "os-pkgs"}
}

// scanReport is one report of the Trivy Operator.
func scanReport(id, repository, tag, digest, system string, ended bool, found ...obj) obj {
	server, path, _ := strings.Cut(repository, "/")
	if server == "library" {
		server, path = "index.docker.io", repository
	}
	counts, rows := map[string]int{}, list{}
	for _, f := range found {
		counts[f["severity"].(string)]++
		rows = append(rows, f)
	}
	return object("VulnerabilityReport", id, obj{"report": obj{"updateTimestamp": Scanned, "scanner": obj{"name": "Trivy", "vendor": "Aqua Security", "version": "0.77.0"},
		"registry": obj{"server": server}, "artifact": obj{"repository": path, "tag": tag, "digest": digest}, "os": obj{"family": system, "name": "12.9", "eosl": ended},
		"summary": obj{"criticalCount": counts["CRITICAL"], "highCount": counts["HIGH"], "mediumCount": counts["MEDIUM"], "lowCount": counts["LOW"], "unknownCount": 0, "noneCount": 0}, "vulnerabilities": rows}})
}

// scanFindings is the answer of ECR about one image. The tag of data/report
// leads to a list of images, and ECR only scans the ones on it.
func scanFindings(a Account, repository, digest string) any {
	answer := func(status string, findings any) obj {
		return obj{"registryId": a.ID, "repositoryName": repository, "imageId": obj{"imageDigest": digest}, "imageScanStatus": obj{"status": status, "description": Secret}, "imageScanFindings": findings}
	}
	enhanced := func(id, severity, status string, packages ...obj) obj {
		rows := list{}
		for _, p := range packages {
			rows = append(rows, p)
		}
		return obj{"awsAccountId": a.ID, "description": Secret, "severity": severity, "status": status, "title": Secret, "type": "PACKAGE_VULNERABILITY", "remediation": obj{"recommendation": obj{"text": Secret}},
			"packageVulnerabilityDetails": obj{"vulnerabilityId": id, "vulnerablePackages": rows, "referenceUrls": list{Secret}}}
	}
	switch repository + "@" + digest {
	case "tools/deployer@" + Digest(Registry+"/tools/deployer:1.4"):
		return answer("ACTIVE", obj{"imageScanCompletedAt": "2026-10-05T03:00:00.123000-03:00", "enhancedFindings": list{
			enhanced("CVE-2026-4444", "HIGH", "ACTIVE", obj{"name": "curl", "version": "8.5.0", "release": "1.amzn2023", "fixedInVersion": "0:8.11.1-4.amzn2023", "filePath": Secret}),
			enhanced("CVE-2026-5555", "CRITICAL", "SUPPRESSED", obj{"name": "curl", "version": "8.5.0"}),
			enhanced("CVE-2026-6666", "MEDIUM", "ACTIVE", obj{"name": "setuptools", "version": "70.0.0", "fixedInVersion": "NotAvailable"})}})
	case "data/report@" + Digest("report on linux/arm64"):
		return answer("ACTIVE", obj{"imageScanCompletedAt": "2026-10-05T03:00:00.123000-03:00", "enhancedFindings": list{}})
	}
	return Missing{"ScanNotFoundException"}
}

func imageIndex(repository, digest string) any {
	images := list{}
	if repository == "data/report" && digest == Digest(Registry+"/data/report:2026.03") {
		member := func(system, architecture string) obj {
			return obj{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": Digest("report on " + system + "/" + architecture), "platform": obj{"os": system, "architecture": architecture}}
		}
		text, _ := json.Marshal(obj{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": list{member("linux", "amd64"), member("linux", "arm64"), member("unknown", "unknown")}})
		images = append(images, obj{"repositoryName": repository, "imageId": obj{"imageDigest": digest}, "imageManifest": string(text)})
	}
	return obj{"images": images, "failures": list{}}
}

// Scan is the answer of a local Trivy, or the message it fails with.
func Scan(image, platform string, packages bool) (any, string) {
	result := func(found ...obj) obj {
		r := obj{"Target": Secret, "Class": "os-pkgs", "Type": "wolfi"}
		if packages {
			r["Packages"] = list{obj{"Name": Secret, "Version": "1"}}
		}
		if len(found) > 0 {
			r["Vulnerabilities"] = found
		}
		return obj{"SchemaVersion": 2, "ArtifactName": image, "Metadata": obj{"OS": obj{"Family": "wolfi", "Name": "1"}, "ImageConfig": obj{"config": obj{"Env": list{"TOKEN=" + Secret}}}}, "Results": list{r}}
	}
	switch {
	case platform != "linux/arm64":
		return nil, "remote error: no child with platform " + platform + " in index"
	case image == "registry.example/monitoring/agent@"+Digest("registry.example/monitoring/agent"):
		return result(obj{"VulnerabilityID": "CVE-2026-7777", "PkgName": "golang.org/x/net", "InstalledVersion": "v0.17.0", "FixedVersion": "0.33.0", "Severity": "HIGH", "Title": Secret, "Description": Secret}), ""
	case image == "registry.example/shop/cart@"+Digest("registry.example/shop/cart:latest"):
		return result(), ""
	}
	return nil, "remote error: GET https://" + Secret + ": MANIFEST_UNKNOWN: manifest unknown"
}

func addon(a Account, name string) obj {
	version, issues := map[string]string{"coredns": "v1.12.4-eksbuild.1", "kube-proxy": "v1.34.1-eksbuild.2", "vpc-cni": "v1.18.0-eksbuild.1"}[name], list{}
	if name == "coredns" {
		issues = append(issues, obj{"code": "InsufficientNumberOfReplicas", "message": Secret, "resourceIds": list{Secret}})
	}
	return obj{"addon": obj{"addonName": name, "clusterName": "platform", "status": "ACTIVE", "addonVersion": version, "health": obj{"issues": issues}, "configurationValues": Secret, "createdAt": "2026-03-06T09:30:00.123000-03:00",
		"modifiedAt": "2026-03-06T09:31:00.123000-03:00", "addonArn": "arn:aws:eks:" + a.Region + ":" + a.ID + ":addon/platform/" + name + "/1ec7a1b2-1111-2222-3333-444455556666", "serviceAccountRoleArn": "arn:aws:iam::" + a.ID + ":role/shop/addon"}}
}

func addonOffers(name, kubernetes string) obj {
	versions := list{}
	offer := func(version string, standard bool) {
		versions = append(versions, obj{"addonVersion": version, "architecture": list{"amd64", "arm64"}, "compatibilities": list{obj{"clusterVersion": kubernetes, "platformVersions": list{"*"}, "defaultVersion": standard}}})
	}
	switch name {
	case "coredns":
		offer("v1.13.2-eksbuild.1", false)
		offer("v1.12.10-eksbuild.1", true)
		offer("v1.12.4-eksbuild.1", false)
	case "kube-proxy":
		offer("v1.34.1-eksbuild.2", true)
	case "vpc-cni": // the installed version is no longer among them
		offer("v1.23.4-eksbuild.3", false)
		offer("v1.21.1-eksbuild.1", true)
	}
	return obj{"addons": list{obj{"addonName": name, "type": "networking", "owner": "aws", "addonVersions": versions}}}
}

// insight is one check that EKS made of the cluster.
func insight(id string) obj {
	make := func(name, category, status, version string, details obj) obj {
		return obj{"id": id, "name": name, "category": category, "kubernetesVersion": version, "description": Secret, "lastRefreshTime": "2026-10-05T03:00:00.123000-03:00", "lastTransitionTime": "2026-09-01T03:00:00.123000-03:00",
			"insightStatus": obj{"status": status, "reason": Secret}, "recommendation": Secret, "resources": list{}, "categorySpecificSummary": details}
	}
	switch id[len(id)-1:] {
	case "1":
		return make("Deprecated APIs removed in Kubernetes v1.35", "UPGRADE_READINESS", "ERROR", "1.35", obj{"deprecationDetails": list{
			obj{"usage": "/apis/flowcontrol.apiserver.k8s.io/v1beta3/flowschemas", "replacedWith": "/apis/flowcontrol.apiserver.k8s.io/v1/flowschemas", "stopServingVersion": "1.35", "clientStats": list{obj{"userAgent": Secret, "numberOfRequestsLast30Days": 7}}},
			obj{"usage": "/apis/unused.example/v1/things", "replacedWith": "/apis/unused.example/v2/things", "stopServingVersion": "1.35", "clientStats": list{}}}})
	case "2":
		return make("Kubelet version skew", "UPGRADE_READINESS", "PASSING", "1.35", obj{})
	case "3":
		return make("Cluster health issues", "MISCONFIGURATION", "WARNING", "", obj{})
	}
	return make("API usage rollback compatibility", "ROLLBACK_READINESS", "ERROR", "1.33", obj{})
}
