#!/usr/bin/env python3
"""Run bornage through the real AWS CLI against a fake AWS on 127.0.0.1.

Checks what a test account rarely shows: request throttling and lists longer
than the read cap, and that the CLI accepts the calls of multi-step reads. Uses made-up credentials, a temporary HOME and a wrapper that
sends every AWS CLI call to the local server, so nothing reaches AWS.

Needs Go and AWS CLI v2. Usage: scripts/cli_check.py [WORD...]
Words select the cases that contain all of them.
"""
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

ROOT = Path(__file__).resolve().parent.parent
CAP = 10000  # engine.sourceLimit
ACCOUNT = "111111111111"
CALLS = 100  # engine.callLimit
REGISTRY = f"{ACCOUNT}.dkr.ecr.us-east-1.amazonaws.com"
UID = "0f0e0d0c-0b0a-4908-8706-050403020100"
FINDINGS = 1200  # of one image, more than a page
STORED = 1200  # images in the first repository, more than a page
ECS = f"arn:aws:ecs:us-east-1:{ACCOUNT}:"

lock = threading.Lock()


def digest(name):
    return "sha256:" + hashlib.sha256(name.encode()).hexdigest()


def cluster(kind):
    """The answers of a small cluster whose images come from ECR."""
    def pod(name):
        return {"metadata": {"name": name, "namespace": "shop"}, "spec": {"nodeName": "n", "containers": [{"name": "c", "image": f"{REGISTRY}/shop/{name}:1"}]},
                "status": {"phase": "Running", "containerStatuses": [{"name": "c", "imageID": f"{REGISTRY}/shop/{name}@{digest(name)}"}]}}
    return {"namespaces": [{"metadata": {"name": "kube-system", "uid": UID}}], "nodes": [{"metadata": {"name": "n"}, "status": {"nodeInfo": {"architecture": "arm64"}}}],
            "pods": [pod(n) for n in ("inspected", "many", "basic", "index", "unknown")], "cronjobs": []}[kind]


KUBECTL = """#!/bin/sh
for path; do :; done
case "$path" in
%s
*) echo 'Error from server (NotFound): the server could not find the requested resource' >&2; exit 1 ;;
esac
"""


def xml(action, body):
    return f'<{action}Response><{action}Result>{body}</{action}Result></{action}Response>'


def page(state, params, name, default):
    start = int(params.get("NextToken") or params.get("Marker") or 0)
    stop = min(start + int(params.get(name) or default), state["items"])
    return range(start, stop), str(stop) if stop < state["items"] else None


def answer(state, action, params):
    if action == "GetCallerIdentity":
        arn = f"arn:aws:sts::{ACCOUNT}:assumed-role/BornageReadOnly/check"
        return xml(action, f"<Arn>{arn}</Arn><UserId>check</UserId><Account>{ACCOUNT}</Account>")
    if action == "DescribeVolumes":
        ids, token = page(state, params, "MaxResults", 1000)
        rows = "".join(f"<item><volumeId>vol-{i:017x}</volumeId><status>available</status><volumeType>gp3</volumeType>"
                       "<size>8</size><encrypted>true</encrypted></item>" for i in ids)
        return f"<DescribeVolumesResponse><volumeSet>{rows}</volumeSet>" + (f"<nextToken>{token}</nextToken>" if token else "") + "</DescribeVolumesResponse>"
    if action == "DescribeAddresses":
        rows = "".join(f"<item><allocationId>eipalloc-{i:017x}</allocationId><publicIp>192.0.2.1</publicIp></item>" for i in range(state["items"]))
        return f"<DescribeAddressesResponse><addressesSet>{rows}</addressesSet></DescribeAddressesResponse>"
    if action == "DescribeTargetGroups":
        ids, token = page(state, params, "PageSize", 400)
        rows = "".join(f"<member><TargetGroupName>tg-{i}</TargetGroupName><TargetType>ip</TargetType><Protocol>HTTP</Protocol><Port>80</Port>"
                       f"<TargetGroupArn>arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT}:targetgroup/tg-{i}/{i:016x}</TargetGroupArn></member>" for i in ids)
        return xml(action, f"<TargetGroups>{rows}</TargetGroups>" + (f"<NextMarker>{token}</NextMarker>" if token else ""))
    if action == "DescribeTargetHealth":  # one target of each kind
        targets = [("i-00000000000000001", 80), ("10.0.0.9", 8080), (f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:f0", None)]
        rows = "".join(f"<member><Target><Id>{i}</Id>{f'<Port>{port}</Port>' if port else ''}</Target><TargetHealth><State>healthy</State></TargetHealth></member>" for i, port in targets)
        return xml(action, f"<TargetHealthDescriptions>{rows}</TargetHealthDescriptions>")
    if action == "DescribeDBMajorEngineVersions":  # AWS leaves the dates out for some engines
        lifecycle = "<LifecycleSupportName>open-source-rds-standard-support</LifecycleSupportName><LifecycleSupportEndDate>2020-02-29T00:00:00Z</LifecycleSupportEndDate>"
        return xml(action, "<DBMajorEngineVersions><DBMajorEngineVersion><Engine>postgres</Engine><MajorEngineVersion>13</MajorEngineVersion><SupportedEngineLifecycles>"
                   f"<SupportedEngineLifecycle>{lifecycle}</SupportedEngineLifecycle></SupportedEngineLifecycles></DBMajorEngineVersion>"
                   "<DBMajorEngineVersion><Engine>custom-oracle-ee</Engine><MajorEngineVersion>19</MajorEngineVersion></DBMajorEngineVersion></DBMajorEngineVersions>")
    if action == "DescribeDBInstances":
        return xml(action, f"<DBInstances><DBInstance><DBInstanceIdentifier>db</DBInstanceIdentifier><DBInstanceArn>arn:aws:rds:us-east-1:{ACCOUNT}:db:db</DBInstanceArn>"
                   "<Engine>postgres</Engine><EngineVersion>13.9</EngineVersion></DBInstance></DBInstances>")
    if action == "GetAccountAuthorizationDetails":  # policies are URL-encoded, and here on another page than the role that has them
        assert (params["Filter.member.1"], params["Filter.member.2"]) == ("Role", "LocalManagedPolicy"), params
        ids, token = page(state, params, "MaxItems", 100)
        iam = f"arn:aws:iam::{ACCOUNT}:"
        document = quote(json.dumps({"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}))
        attached = f"<member><PolicyName>all</PolicyName><PolicyArn>{iam}policy/all</PolicyArn></member>"
        inline = f"<member><PolicyName>own</PolicyName><PolicyDocument>{document}</PolicyDocument></member>"
        roles = "".join(f"<member><RoleName>r{i:05}</RoleName><Arn>{iam}role/r{i:05}</Arn><Path>/</Path><RoleId>x</RoleId><CreateDate>2026-01-02T03:04:05Z</CreateDate>"
                        f"<AttachedManagedPolicies>{attached if i == 0 else ''}</AttachedManagedPolicies><RolePolicyList>{inline if i == 1 else ''}</RolePolicyList><InstanceProfileList/></member>" for i in ids)
        policies = "" if token else (f"<member><PolicyName>all</PolicyName><Arn>{iam}policy/all</Arn><PolicyVersionList><member><VersionId>v1</VersionId><IsDefaultVersion>true</IsDefaultVersion>"
                                     f"<Document>{document}</Document></member></PolicyVersionList></member>")
        return xml(action, f"<RoleDetailList>{roles}</RoleDetailList><Policies>{policies}</Policies><IsTruncated>{'true' if token else 'false'}</IsTruncated>" + (f"<Marker>{token}</Marker>" if token else ""))
    if action == "GetIdleRecommendations":
        if not state["items"]:
            return 400, json.dumps({"__type": "OptInRequiredException", "message": f"Aws account {ACCOUNT} is not registered for recommendation."})
        assert params["maxResults"] == 100, params
        rows = [{"resourceArn": f"arn:aws:ec2:us-east-1:{ACCOUNT}:volume/vol-{i:017x}", "accountId": ACCOUNT, "resourceType": "EBSVolume", "finding": "Idle", "lookBackPeriodInDays": 14.0,
                 "savingsOpportunity": {"estimatedMonthlySavings": {"currency": "USD", "value": 1.239}}} for i in range(min(100, state["items"]))]
        return json.dumps({"idleRecommendations": rows, **({"nextToken": "more"} if state["items"] > 100 else {})})
    if action == "DescribeClusterVersions":
        assert params["query"].get("includeAll") == ["true"], params
        return json.dumps({"clusterVersions": [{"clusterVersion": "1.35", "versionStatus": "STANDARD_SUPPORT", "endOfStandardSupportDate": 1577836800, "endOfExtendedSupportDate": 1609459200}]})
    if action == "ListCertificates":
        ids, token = page(state, params, "MaxItems", 1000)
        rows = [{"CertificateArn": f"arn:aws:acm:us-east-1:{ACCOUNT}:certificate/00000000-0000-0000-0000-{i:012x}", "DomainName": "example.com",
                 "Status": "ISSUED", "Type": "AMAZON_ISSUED", "KeyAlgorithm": "EC-prime256v1", "InUse": False, "NotAfter": 1800000000} for i in ids]
        return json.dumps({"CertificateSummaryList": rows, **({"NextToken": token} if token else {})})
    if action == "DescribeLoadBalancers" and params["Version"] == "2012-06-01":  # the classic ones have the same action in an older API
        ids, token = page(state, params, "PageSize", 400)
        rows = "".join(f"<member><LoadBalancerName>old-{i}</LoadBalancerName><DNSName>old-{i}.example.invalid</DNSName><Scheme>internet-facing</Scheme><VPCId>vpc-00000000</VPCId>"
                       "<ListenerDescriptions><member><Listener><Protocol>TCP</Protocol><LoadBalancerPort>443</LoadBalancerPort><InstancePort>80</InstancePort></Listener></member></ListenerDescriptions>"
                       "<Instances><member><InstanceId>i-00000000000000001</InstanceId></member></Instances></member>" for i in ids)
        return xml(action, f"<LoadBalancerDescriptions>{rows}</LoadBalancerDescriptions>" + (f"<NextMarker>{token}</NextMarker>" if token else ""))
    if action == "DescribeLoadBalancers":
        rows = "".join(f"<member><LoadBalancerName>lb-{i}</LoadBalancerName><LoadBalancerArn>{lb(i)}</LoadBalancerArn></member>" for i in range(state["items"]))
        return xml(action, f"<LoadBalancers>{rows}</LoadBalancers>")
    if action == "DescribeListeners":
        arn = params["LoadBalancerArn"]
        return xml(action, f"<Listeners><member><ListenerArn>{arn.replace('loadbalancer', 'listener')}/{1:016x}</ListenerArn><LoadBalancerArn>{arn}</LoadBalancerArn>"
                   "<Port>443</Port><Protocol>HTTPS</Protocol><DefaultActions><member><Type>redirect</Type></member></DefaultActions></member></Listeners>")
    if action == "ListClusters" and params["service"] == "ecs":
        return json.dumps({"clusterArns": [f"{ECS}cluster/c{i}" for i in range(state["items"])]})
    if action == "DescribeClusters":
        return json.dumps({"clusters": [{"clusterArn": a, "status": "ACTIVE"} for a in params["clusters"]]})
    if action == "ListServices":  # as many services as clusters, so batches of ten are needed
        return json.dumps({"serviceArns": [f"{ECS}service/{params['cluster'].split('/')[1]}/s{i}" for i in range(state["items"])]})
    if action == "DescribeServices":
        return json.dumps({"services": [{"serviceArn": a, "clusterArn": params["cluster"], "status": "ACTIVE"} for a in params["services"]]})
    if action == "ListClusters":
        return json.dumps({"clusters": [f"c{i}" for i in range(state["items"])]})
    if action == "DescribeCluster":
        name = params["names"][0]
        return json.dumps({"cluster": {"name": name, "arn": f"arn:aws:eks:us-east-1:{ACCOUNT}:cluster/{name}", "status": "ACTIVE", "version": "1.35"}})
    if action == "ListPodIdentityAssociations":
        return json.dumps({"associations": [{"associationId": "a-00000000000000001", "clusterName": params["names"][0]}]})
    if action == "DescribePodIdentityAssociation":
        cluster, name = params["names"]
        return json.dumps({"association": {"associationId": name, "clusterName": cluster, "namespace": "shop", "serviceAccount": "web", "roleArn": f"arn:aws:iam::{ACCOUNT}:role/web",
                                           "associationArn": f"arn:aws:eks:us-east-1:{ACCOUNT}:podidentityassociation/{cluster}/{name}"}})
    if action == "ListAddons":
        return json.dumps({"addons": ["coredns", "vpc-cni"]})
    if action == "DescribeAddon":
        name, addon = params["names"]
        return json.dumps({"addon": {"addonName": addon, "clusterName": name, "status": "ACTIVE", "addonVersion": "v1.12.4-eksbuild.1", "createdAt": 1577836800, "modifiedAt": 1577836800,
                                     "health": {"issues": [{"code": "AccessDenied", "message": "x"}] if addon == "vpc-cni" else []}, "addonArn": f"arn:aws:eks:us-east-1:{ACCOUNT}:addon/{name}/{addon}/00000000-0000-0000-0000-000000000000"}})
    if action == "DescribeAddonVersions":
        assert params["query"]["kubernetesVersion"] == ["1.35"], params
        rows = [{"addonVersion": v, "compatibilities": [{"clusterVersion": "1.35", "platformVersions": ["*"], "defaultVersion": v.startswith("v1.12.10")}]} for v in ("v1.12.10-eksbuild.1", "v1.12.4-eksbuild.1")]
        return json.dumps({"addons": [{"addonName": params["query"]["addonName"][0], "addonVersions": rows}]})
    if action in ("ListInsights", "DescribeInsight"):
        row = {"id": "00000000-0000-0000-0000-00000000000%d", "name": "Deprecated APIs", "category": "UPGRADE_READINESS", "kubernetesVersion": "1.36", "lastRefreshTime": 1577836800, "lastTransitionTime": 1577836800}
        rows = [{**row, "id": row["id"] % i, "insightStatus": {"status": s, "reason": "x"}} for i, s in enumerate(("PASSING", "ERROR"))]
        if action == "ListInsights":
            return json.dumps({"insights": rows})
        assert params["names"][1] == rows[1]["id"], params  # nothing to ask about one that passes
        return json.dumps({"insight": {**rows[1], "resources": [], "categorySpecificSummary": {"deprecationDetails": [
            {"usage": f"/apis/{n}/v1beta1/x", "replacedWith": f"/apis/{n}/v1/x", "stopServingVersion": "1.36", "clientStats": c} for n, c in (("used", [{"userAgent": "x", "numberOfRequestsLast30Days": 1}]), ("idle", []))]}}})
    if action == "DescribeImageScanFindings":
        name, asked = params["repositoryName"].removeprefix("shop/"), params["imageId"]["imageDigest"]
        head = {"registryId": ACCOUNT, "repositoryName": params["repositoryName"], "imageId": params["imageId"]}
        if name in ("index", "unknown") and asked == digest(name):
            return 400, json.dumps({"__type": "ScanNotFoundException", "message": f"Image scan does not exist for the image with '{asked}'"})
        if name == "basic":
            rows = [{"name": "CVE-2026-1", "severity": "HIGH", "attributes": [{"key": "package_version", "value": "1:2~deb12u1"}, {"key": "package_name", "value": "libstdc++6"}]}]
            return json.dumps({**head, "imageScanStatus": {"status": "COMPLETE"}, "imageScanFindings": {"imageScanCompletedAt": int(time.time()) - 60, "findings": rows}})
        ids, token = page({"items": FINDINGS if name == "many" else 1}, {**params, "NextToken": params.get("nextToken")}, "maxResults", 100)
        rows = [{"severity": "CRITICAL", "status": "ACTIVE", "packageVulnerabilityDetails": {"vulnerabilityId": f"CVE-2026-{i:04}", "vulnerablePackages": [
            {"name": "openssl", "version": "3.0", "release": "1", "fixedInVersion": "0:3.1-1"}]}} for i in ids]
        return json.dumps({**head, "imageScanStatus": {"status": "ACTIVE"}, "imageScanFindings": {"imageScanCompletedAt": 1577836800, "enhancedFindings": rows}, **({"nextToken": token} if token else {})})
    if action == "DescribeRepositories":
        ids, token = page(state, {**params, "NextToken": params.get("nextToken")}, "maxResults", 100)
        rows = [{"repositoryName": f"shop/r{i}", "registryId": ACCOUNT, "repositoryUri": f"{REGISTRY}/shop/r{i}", "createdAt": 1577836800, "imageTagMutability": "MUTABLE"} for i in ids]
        return json.dumps({"repositories": rows, **({"nextToken": token} if token else {})})
    if action == "DescribeImages" and "repositoryName" in params:
        name = params["repositoryName"]
        ids, token = page({"items": STORED if name == "shop/r0" else 1}, {**params, "NextToken": params.get("nextToken")}, "maxResults", 100)
        rows = [{"registryId": ACCOUNT, "repositoryName": name, "imageDigest": digest(f"{name}/{i}"), "imageSizeInBytes": 1, "imagePushedAt": 1577836800 + i, "artifactMediaType": "application/vnd.oci.image.config.v1+json",
                 "imageManifestMediaType": "application/vnd.oci.image.manifest.v1+json", **({} if i in (2, 4) else {"imageTags": [f"v{i}"]})} for i in ids]
        if name == "shop/r0" and rows and ids[0] == 0:  # a list of 2 and 4
            rows[0] = {**rows[0], "imageManifestMediaType": "application/vnd.oci.image.index.v1+json"}
            del rows[0]["artifactMediaType"]
        return json.dumps({"imageDetails": rows, **({"nextToken": token} if token else {})})
    if params.get("service") == "inspector2":
        body = params["body"]
        mine = [{"comparison": "EQUALS", "value": ACCOUNT}]
        assert mine in (body.get("accountIds"), *(v for v in body.get("filterCriteria", {}).values())), body  # never the whole organization
        ids, token = page({"items": STORED}, {**body, "NextToken": body.get("nextToken")}, "maxResults", 25)
        more = {"nextToken": token} if token else {}
        arn = lambda i: f"arn:aws:ecr:us-east-1:{ACCOUNT}:repository/shop/r0/{digest(f'shop/r0/{i}')}"
        if action == "ListCoverage":
            return json.dumps({**more, "coveredResources": [{"accountId": ACCOUNT, "resourceId": arn(i), "resourceType": "AWS_ECR_CONTAINER_IMAGE", "scanType": "PACKAGE", "lastScannedAt": 1577836800,
                "scanStatus": {"statusCode": "ACTIVE", "reason": "SUCCESSFUL"} if i else {"statusCode": "INACTIVE", "reason": "UNSUPPORTED_MEDIA_TYPE"}} for i in ids]})
        even = [i for i in ids if i and i % 2 == 0]
        if action == "ListFindingAggregations":
            return json.dumps({**more, "aggregationType": "AWS_ECR_CONTAINER", "responses": [{"awsEcrContainerAggregation": {"accountId": ACCOUNT, "resourceId": arn(i), "severityCounts": {"all": 4, "critical": 1, "high": 2, "medium": 0}}} for i in even]})
        if not any(m["value"] == "CVE-2026-1" for m in body["filterCriteria"].get("vulnerabilityId", [])):
            return json.dumps({"findings": []})
        return json.dumps({**more, "findings": [{"awsAccountId": ACCOUNT, "severity": "CRITICAL", "status": "ACTIVE", "resources": [{"id": arn(i), "type": "AWS_ECR_CONTAINER_IMAGE", "details": {"awsEcrContainerImage": {"pushedAt": 1577836800}}}],
            "packageVulnerabilityDetails": {"vulnerabilityId": "CVE-2026-1", "relatedVulnerabilities": [], "vulnerablePackages": [{"name": "openssl", "version": "3.0", "fixedInVersion": "3.1"}]}} for i in even]})
    if action == "BatchGetImage" and params["repositoryName"] == "shop/r0":
        rows = [{"digest": digest(f"shop/r0/{i}"), "platform": {"os": "linux", "architecture": a}} for i, a in ((2, "amd64"), (4, "arm64"))]
        return json.dumps({"images": [{"imageId": params["imageIds"][0], "imageManifest": json.dumps({"manifests": rows})}], "failures": []})
    if action == "BatchGetImage":
        assert len(params["acceptedMediaTypes"]) == 2 and len(params["imageIds"]) == 1, params
        rows = [{"digest": digest(a), "platform": {"os": "linux", "architecture": a}} for a in ("amd64", "arm64")]
        found = [{"imageManifest": json.dumps({"manifests": rows})}] if params["repositoryName"] == "shop/index" else []
        return json.dumps({"images": found, "failures": []})
    if action == "ListNodegroups":
        return json.dumps({"nodegroups": ["general"]})
    if action == "DescribeNodegroup":
        cluster, name = params["names"]
        return json.dumps({"nodegroup": {"nodegroupName": name, "clusterName": cluster, "status": "ACTIVE",
                                         "nodegroupArn": f"arn:aws:eks:us-east-1:{ACCOUNT}:nodegroup/{cluster}/{name}/00000000-0000-0000-0000-000000000000"}})
    if action == "ListBuckets":
        assert params["query"].get("bucket-region") == ["us-east-1"], params
        rows = "".join(f"<Bucket><Name>bucket-{i}</Name><CreationDate>2026-01-02T03:04:05.000Z</CreationDate><BucketRegion>us-east-1</BucketRegion></Bucket>" for i in range(state["items"]))
        return f"<ListAllMyBucketsResult><Buckets>{rows}</Buckets></ListAllMyBucketsResult>"
    if action == "GetPublicAccessBlock" and params["service"] == "s3control":
        return '<PublicAccessBlockConfiguration xmlns="http://awss3control.amazonaws.com/doc/2018-08-20/"><IgnorePublicAcls>false</IgnorePublicAcls></PublicAccessBlockConfiguration>'
    if action == "GetPublicAccessBlock":  # what S3 says about a bucket nobody configured
        return 404, "<Error><Code>NoSuchPublicAccessBlockConfiguration</Code><Message>The public access block configuration was not found</Message></Error>"
    if action == "GetBucketPolicyStatus":
        if params["names"][0] != "bucket-0":
            return 404, "<Error><Code>NoSuchBucketPolicy</Code><Message>The bucket policy does not exist</Message></Error>"
        return "<PolicyStatus><IsPublic>true</IsPublic></PolicyStatus>"
    if action == "GetBucketAcl":
        everyone = '<Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee>'
        return f"<AccessControlPolicy><Owner><ID>o</ID></Owner><AccessControlList><Grant>{everyone}<Permission>READ</Permission></Grant></AccessControlList></AccessControlPolicy>"
    if action == "ListFunctions":
        return json.dumps({"Functions": [{"FunctionName": f"f{i}", "FunctionArn": f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:f{i}", "Role": f"arn:aws:iam::{ACCOUNT}:role/f{i}"} for i in range(state["items"])]})
    if action == "ListFunctionUrlConfigs":
        return json.dumps({"FunctionUrlConfigs": [{"FunctionArn": f"arn:aws:lambda:us-east-1:{ACCOUNT}:function:{params['names'][0]}", "AuthType": "NONE"}]})
    if action in ("DescribeDBSnapshots", "DescribeDBClusterSnapshots"):
        assert params["SnapshotType"] == "manual", params
        kind = action[8:-1]
        return xml(action, f"<{kind}s>" + "".join(f"<{kind}><{kind}Identifier>s{i}</{kind}Identifier></{kind}>" for i in range(state["items"])) + f"</{kind}s>")
    if action in ("DescribeDBSnapshotAttributes", "DescribeDBClusterSnapshotAttributes"):
        kind = action[8:-10]
        return xml(action, f"<{kind}AttributesResult><{kind}Identifier>{params[kind + 'Identifier']}</{kind}Identifier><{kind}Attributes><{kind}Attribute>"
                   f"<AttributeName>restore</AttributeName><AttributeValues><AttributeValue>all</AttributeValue></AttributeValues></{kind}Attribute></{kind}Attributes></{kind}AttributesResult>")
    if action == "ListAnalyzers":
        return json.dumps({"analyzers": [{"arn": f"arn:aws:access-analyzer:us-east-1:{ACCOUNT}:analyzer/a", "name": "a", "type": "ACCOUNT", "status": "ACTIVE", "createdAt": "2026-01-02T03:04:05Z"}]})
    if action == "ListFindings":
        assert params["body"]["filter"] == {"status": {"eq": ["ACTIVE"]}}, params
        return json.dumps({"findings": [{"id": f"{i}", "resource": f"arn:aws:sqs:us-east-1:{ACCOUNT}:q{i}", "resourceType": "AWS::SQS::Queue", "resourceOwnerAccount": ACCOUNT, "isPublic": True} for i in range(state["items"])]})
    if action in ("DescribeSnapshots", "DescribeImages"):
        mine = params.get("Owner.1") or params.get("OwnerId.1")
        assert mine == "self", params
        if action == "DescribeImages":
            rows = "".join(f"<item><imageId>ami-{i:017x}</imageId><imageOwnerId>{ACCOUNT}</imageOwnerId><isPublic>true</isPublic></item>" for i in range(state["items"]))
            return f"<DescribeImagesResponse><imagesSet>{rows}</imagesSet></DescribeImagesResponse>"
        shared = 1 if params.get("RestorableBy.1") == "all" else state["items"]
        rows = "".join(f"<item><snapshotId>snap-{i:017x}</snapshotId><ownerId>{ACCOUNT}</ownerId></item>" for i in range(shared))
        return f"<DescribeSnapshotsResponse><snapshotSet>{rows}</snapshotSet></DescribeSnapshotsResponse>"
    if action == "GetSnapshotBlockPublicAccessState":
        return f"<{action}Response><state>unblocked</state></{action}Response>"
    if action == "DescribeInstanceImageMetadata":
        rows = "".join(f"<item><instanceId>i-{i:017x}</instanceId><instanceOwnerId>{ACCOUNT}</instanceOwnerId></item>" for i in range(state["items"]))
        return f"<{action}Response><instanceImageMetadataSet>{rows}</instanceImageMetadataSet></{action}Response>"
    return None


def lb(i):
    return f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT}:loadbalancer/app/lb-{i}/{i:016x}"


def rest(service, path, query):
    """The operation behind a REST path, and the names inside it."""
    if service == "s3" and "configuration" in path:  # s3control signs as s3
        return "GetPublicAccessBlock", []
    if service == "s3":
        for name, action in {"publicAccessBlock": "GetPublicAccessBlock", "policyStatus": "GetBucketPolicyStatus", "acl": "GetBucketAcl"}.items():
            if name in query:
                return action, [path.strip("/")]
        return "ListBuckets", []
    if service == "access-analyzer":
        return "ListFindings" if "finding" in path else "ListAnalyzers", []
    if service == "inspector2":
        return {"/coverage/list": "ListCoverage", "/findings/aggregation/list": "ListFindingAggregations", "/findings/list": "ListFindings"}[path], []
    if service == "lambda" and path.rstrip("/").endswith("/urls"):
        return "ListFunctionUrlConfigs", [path.split("/functions/")[1].split("/")[0]]
    if service == "eks" and path.startswith("/cluster-versions"):
        return "DescribeClusterVersions", []
    if service == "eks" and path.startswith("/addons/"):
        return "DescribeAddonVersions", []
    if service == "eks":
        names = [unquote(p) for p in path.strip("/").split("/")][1:]
        if "pod-identity-associations" in names:
            return "DescribePodIdentityAssociation" if len(names) == 3 else "ListPodIdentityAssociations", names[::2]
        for kind, action in (("addons", "Addon"), ("insights", "Insight")):
            if kind in names:
                return f"Describe{action}" if len(names) == 3 else f"List{action}s", names[::2]
        return {0: "ListClusters", 1: "DescribeCluster", 2: "ListNodegroups", 3: "DescribeNodegroup"}[len(names)], names[::2]
    return "ListFunctions", []


def refusal(service, content):
    """The throttling error in each service's own protocol."""
    if service == "ec2":
        return 503, {}, "<Response><Errors><Error><Code>RequestLimitExceeded</Code><Message>Request limit exceeded.</Message></Error></Errors></Response>"
    if service in ("s3", "s3control"):
        return 503, {}, "<Error><Code>SlowDown</Code><Message>Reduce your request rate.</Message></Error>"
    if service in ("eks", "access-analyzer", "inspector2"):
        return 429, {"x-amzn-ErrorType": "ThrottlingException"}, '{"message":"Rate exceeded"}'
    if service == "lambda":
        return 429, {"x-amzn-ErrorType": "TooManyRequestsException"}, '{"message":"Rate exceeded","Reason":"CallerRateLimitExceeded"}'
    if "json" in content:
        return 400, {"x-amzn-query-error": "Throttling;Sender"}, '{"__type":"ThrottlingException","message":"Rate exceeded"}'
    if "cbor" in content or "form" not in content:
        return 500, {}, f"{service} uses a protocol this check does not speak: {content}"
    return 400, {}, "<ErrorResponse><Error><Type>Sender</Type><Code>Throttling</Code><Message>Rate exceeded</Message></Error></ErrorResponse>"


class FakeAWS(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        state = self.server.state
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        content = self.headers.get("Content-Type") or ""
        service = re.search(r"/([a-z0-9-]+)/aws4_request", self.headers["Authorization"])[1]
        if "form" in content:
            params = {k: v[0] for k, v in parse_qs(raw).items()}
            action = params["Action"]
        elif target := self.headers.get("X-Amz-Target"):
            params, action = json.loads(raw) if raw else {}, target.split(".")[-1]
        else:
            url = urlsplit(self.path)
            query = parse_qs(url.query, keep_blank_values=True)
            action, names = rest(service, url.path, query)
            service = "s3control" if "configuration" in url.path else service
            params = {"names": names, "query": query, "body": json.loads(raw) if raw.startswith("{") else {}}
        params["service"] = service
        with lock:
            state["calls"][action] = seen = state["calls"].get(action, 0) + 1
        if action != "GetCallerIdentity" and state["throttle"](seen):
            status, headers, body = refusal(service, content)
        else:
            status, headers, body = 200, {}, answer(state, action, params)
        if isinstance(body, tuple):
            status, body = body
        if body is None:
            status, body = 400, "no such action"
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Type", "application/x-amz-json-1.1" if body.startswith("{") else "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    do_GET = do_POST

    def log_message(self, *_):
        pass


# A profile for SSO without a sign-in. The AWS CLI stops before any request.
SIGNED_OUT = f"""
[profile "two words"]
region = us-east-1
[profile signed-out]
region = us-east-1
sso_session = made-up
sso_account_id = {ACCOUNT}
sso_role_name = BornageReadOnly
[sso-session made-up]
sso_start_url = https://sso.invalid/start
sso_region = us-east-1
"""


def run(home, real, args, items=5, throttle=lambda seen: False, config="config.json"):
    """Run bornage against its own fake AWS. throttle says whether to refuse a
    call, given how many times its action was seen."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeAWS)
    server.state = {"items": items, "throttle": throttle, "calls": {}}
    threading.Thread(target=server.serve_forever, daemon=True).start()
    path = Path(tempfile.mkdtemp(dir=home))
    # S3 Control puts the account ID in front of the host name, which does not
    # resolve here. A proxy setting sends those calls to the same server.
    (path / "aws").write_text(f"""#!/bin/sh
host=127.0.0.1:{server.server_port}
case " $* " in *" s3control "*) export HTTP_PROXY="http://$host"; host=fake.invalid ;; esac
exec {shlex.quote(os.path.realpath(real))} "$@" --endpoint-url "http://$host"
""")
    (path / "aws").chmod(0o755)
    answers = "\n".join(f"*/{kind}*) echo {shlex.quote(json.dumps({'kind': 'List', 'items': cluster(kind)}))} ;;" for kind in ("namespaces", "nodes", "pods", "cronjobs"))
    (path / "kubectl").write_text(KUBECTL % answers)
    (path / "kubectl").chmod(0o755)
    env = {"HOME": str(home), "PATH": f"{path}:/usr/bin:/bin", "BORNAGE_CONFIG": str(home / config)}
    out = subprocess.run([home / "bornage", *args, "--timeout", "2m"], env=env, capture_output=True, text=True)
    server.shutdown()
    report = json.loads(out.stdout)
    result = report["results"][0]
    return report, result, (result.get("error") or {}).get("code"), out.returncode, server.state["calls"]


def main():
    real = shutil.which("aws") or sys.exit("AWS CLI v2 is required")
    print(subprocess.run([real, "--version"], capture_output=True, text=True).stdout.split()[0])
    always = lambda seen: True
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp)
        (home / ".aws").mkdir()
        (home / ".aws/config").write_text("[profile lab]\naws_access_key_id = made-up\naws_secret_access_key = made-up\n" + SIGNED_OUT)
        config = home / "config.json"
        config.write_text(json.dumps({"version": 1, "targets": [
            {"name": "lab", "profile": "lab", "account": ACCOUNT, "region": "us-east-1", "role": "BornageReadOnly"}],
            "clusters": [{"name": "real", "context": "x", "uid": UID, "target": "lab"}]}))
        config.chmod(0o600)
        subprocess.run(["go", "build", "-o", home / "bornage", "./cmd/bornage"], cwd=ROOT, check=True)
        catalog = json.loads(subprocess.check_output(["go", "run", "./scripts/catalogjson"], cwd=ROOT))

        def lists(command, items, want, truncated):
            _, result, error, _, calls = run(home, real, ["aws", "-t", "lab", *command, "--limit", "1"], items=items)
            ok = error is None and result["observed"] == want and ("source" in result["truncated"]) == truncated
            return ok, f"{items} items or parents, observed {result['observed']}, {sum(calls.values()) - 1} requests, truncated {result['truncated']}, error {error}"

        def throttled(command):
            report, _, error, code, calls = run(home, real, ["aws", "-t", "lab", *command], throttle=always)
            tries = max(n for a, n in calls.items() if a != "GetCallerIdentity")
            return error == "throttled" and report["partial"] and code != 0 and tries == 3, f"{tries} tries, exit {code}, error {error}"

        def once():
            _, result, _, code, _ = run(home, real, ["aws", "-t", "lab", "ec2", "describe-volumes"], throttle=lambda seen: seen == 1)
            return code == 0 and result["observed"] == 5, f"exit {code}, observed {result['observed']}"

        def third_page():
            _, result, error, code, _ = run(home, real, ["aws", "-t", "lab", "ec2", "describe-volumes"], items=5000, throttle=lambda seen: seen > 2)
            return code != 0 and error == "throttled" and not result["records"], f"exit {code}, error {error}, records {len(result['records'])}"

        def trace():
            report, result, error, code, _ = run(home, real, ["trace", "-t", "lab", "sg-00000000000000000"], throttle=always)
            return code != 0 and report["partial"], f"exit {code}, error {error}, failed reads {len(result.get('sources') or [])} of {result.get('reads')}"

        def exposed():
            """The whole path, with S3 answering that nothing is configured."""
            _, result, error, code, _ = run(home, real, ["exposed", "-t", "lab", "bucket", "snapshot", "image", "function", "db_snapshot", "db_cluster_snapshot", "resource_policy"], items=3)
            kinds = {}
            for r in result["records"]:
                kinds[r["type"]] = kinds.get(r["type"], 0) + 1
            why = result["records"][0]["why"]
            want = {"bucket": 3, "snapshot": 1, "image": 3, "function": 3, "db_snapshot": 3, "db_cluster_snapshot": 3, "resource_policy": 3}
            return code == 0 and kinds == want and why == "public through bucket policy and access list for everyone", f"exit {code}, error {error}, {kinds}, {result.get('sources')}"

        def expiring():
            """The support dates in both formats AWS uses, joined to what runs."""
            _, result, error, code, _ = run(home, real, ["expiring", "-t", "lab", "eks_cluster", "db_instance"], items=1)
            got = [(r["type"], r["version"], r["date"]) for r in result["records"]]
            return code == 0 and got == [("db_instance", "postgres 13.9", "2020-02-29"), ("eks_cluster", "1.35", "2021-01-01")], f"exit {code}, error {error}, {got}"

        def targets():
            _, result, error, code, _ = run(home, real, ["aws", "-t", "lab", "elbv2", "describe-target-health"], items=1)
            r = result["records"][0]
            got = [r[k] for k in ("instance_ids", "ip_addresses", "function_names", "ports", "states")]
            return code == 0 and got == [["i-00000000000000001"], ["10.0.0.9"], ["f0"], ["80", "8080"], ["healthy"]], f"exit {code}, error {error}, {got}"

        def roles():
            """What a role may do, from policies that arrive two pages later."""
            _, result, error, code, calls = run(home, real, ["aws", "-t", "lab", "iam", "get-account-authorization-details", "--limit", "3"], items=2500)
            got = [(r["role_name"], r["full_access_policies"], r["full_access_inline"]) for r in result["records"]]
            return (code == 0 and calls["GetAccountAuthorizationDetails"] == 3 and result["observed"] == 2500 and
                    got == [("r00000", ["all"], False), ("r00001", [], True), ("r00002", [], False)]), f"exit {code}, error {error}, {got}"

        def idle():
            _, result, error, code, _ = run(home, real, ["unused", "-t", "lab", "idle"], items=2)
            got = [(r["id"][-2:], r["monthly_usd"], r["why"]) for r in result["records"]]
            why = "AWS Compute Optimizer found it idle over 14 days"
            return code == 0 and got == [("00", 1.24, why), ("01", 1.24, why)], f"exit {code}, error {error}, {got}"

        def idle_is_off():
            """An account that never turned Compute Optimizer on."""
            _, result, error, code, _ = run(home, real, ["unused", "-t", "lab", "idle"], items=0)
            return code == 0 and result["not_checked"] == ["idle"] and "not turned it on" in result["note"], f"exit {code}, error {error}, {result['note']}"

        def outdated():
            """Notices with their details, and add-ons against what EKS offers."""
            _, result, error, code, _ = run(home, real, ["outdated", "-t", "lab"], items=1)
            got = [(r["id"][-10:], r["why"][:24], r["default_version"], r["details"]) for r in result["records"]]
            return (code == 0 and "not_checked" not in result and got == [
                ("0000000001", "EKS reports an error, so", None, ["in use: /apis/used/v1beta1/x", "replaced with: /apis/used/v1/x", "removed in: 1.36"]), ("c0/vpc-cni", "EKS reports a problem wi", None, ["AccessDenied"]),
                ("c0/coredns", "older than the default f", "v1.12.10-eksbuild.1", []), ("c0/vpc-cni", "older than the default f", "v1.12.10-eksbuild.1", [])]), f"exit {code}, error {error}, {got}, {result.get('sources')}"

        def vulnerable():
            """Both kinds of scan, more findings than a page, and an image that is a list."""
            _, result, error, code, calls = run(home, real, ["vulnerable", "-c", "real"])
            got = {r["image"].split("/")[-1]: (r["status"], r["source"], r["critical"], r["high"], r["fixable"], r["why"]) for r in result["records"]}
            want = {"many:1": ("vulnerable", "inspector", FINDINGS, 0, FINDINGS, None), "inspected:1": ("vulnerable", "inspector", 1, 0, 1, None), "index:1": ("vulnerable", "inspector", 1, 0, 1, None),
                    "basic:1": ("vulnerable", "ecr_basic", 0, 1, None, None), "unknown:1": ("not_verified", "ecr", None, None, None, "not_scanned")}
            return code == 0 and got == want and calls["BatchGetImage"] == 2, f"exit {code}, error {error}, {got}, {calls}, {result.get('sources')}"

        def vulnerable_throttled():
            _, result, error, code, _ = run(home, real, ["vulnerable", "-c", "real"], throttle=always)
            return code == 1 and result["records"] and not any(r["status"] == "none_known" for r in result["records"]) and result["not_checked"] == ["kube_image"], f"exit {code}, error {error}, {result['records']}"

        def registry():
            """Every image of a registry, over many pages from ECR and Inspector."""
            _, result, error, code, calls = run(home, real, ["vulnerable", "-t", "lab", "--limit", "1000", "--bytes", "4194304"])
            count = {r["status"]: r["count"] for r in result["by_type"]}
            listed = sorted((r["platform"], r["tags"]) for r in result["records"] if r["platform"])
            some = STORED // 2 - 1
            first = result["records"][0]
            return (code == 0 and count == {"vulnerable": some, "not_verified": STORED - 1 - some + 4} and listed == [("linux/amd64", ["v0"]), ("linux/arm64", ["v0"])] and "source" not in result["truncated"] and
                    [first[k] for k in ("critical", "high", "medium", "other")] == [1, 2, 0, 1] and calls["ListCoverage"] > 1), f"exit {code}, error {error}, {count}, {listed}, {calls}, {result.get('sources')}"

        def registry_about():
            _, result, error, code, calls = run(home, real, ["vulnerable", "-t", "lab", "CVE-2026-1", "--limit", "1000", "--bytes", "4194304"])
            return code == 0 and result["matched"] == len(result["records"]) == STORED // 2 - 1 and result["not_checked"] == ["ecr_image"], f"exit {code}, error {error}, {result['matched']}, {calls}, {result.get('sources')}"

        def registry_throttled():
            _, result, error, code, _ = run(home, real, ["vulnerable", "-t", "lab"], throttle=always)
            return code == 1 and not result["records"] and result["not_checked"] == ["ecr_image"], f"exit {code}, error {error}, {result.get('sources')}"

        def profiles():
            _, result, error, code, calls = run(home, real, ["config", "profiles"], config="none.json")
            got = [r["profile"] for r in result["records"]]
            return code == 0 and not calls and got[-2:] == ["lab", "signed-out"] and "1 name left out" in result["note"], f"exit {code}, error {error}, {got}"

        def setup():
            """A config from a profile that answers, and none when one does not."""
            new = home / "setup/config.json"
            init = lambda *args: run(home, real, ["config", "init", *args], config="setup/config.json")
            _, _, error, code, _ = init("--profile", "lab")
            got = [code, error]
            report, _, _, code, _ = init("--profile", "lab", "--profile", "signed-out", "--profile", "missing", "--region", "us-east-1")
            got += [code] + [(r.get("error") or {}).get("code") for r in report["results"]] + [new.exists()]
            _, _, _, code, _ = init("--profile", "sandbox=lab", "--region", "us-east-1")
            got += [code, json.loads(new.read_text())["targets"]]
            want = {"name": "sandbox", "profile": "lab", "account": ACCOUNT, "region": "us-east-1", "role": "BornageReadOnly"}
            return got == [1, "region_missing", 1, None, "session_expired", "profile_not_found", None, False, 0, [want]], got

        cases = [(lists, (tuple(c.split()), items, CAP, items > CAP)) for items in (CAP, CAP + 500)
                 for c in ("ec2 describe-volumes", "ec2 describe-addresses", "elbv2 describe-target-groups", "acm list-certificates", "elb describe-load-balancers")]
        # One call per parent, or per batch of names. More parents than the call limit is an incomplete read.
        cases += [(lists, (tuple(c.split()), items, want, cut)) for c, items, want, cut in (
            ("elbv2 describe-listeners", 5, 5, False), ("elbv2 describe-listeners", CALLS + 5, CALLS, True),
            ("elbv2 describe-target-health", 5, 5, False), ("elbv2 describe-target-health", CALLS + 5, CALLS, True),
            ("ecs describe-clusters", CALLS + 5, CALLS + 5, False), ("ecs describe-services", 12, 144, False),
            ("eks describe-cluster", 5, 5, False), ("eks describe-nodegroup", 5, 5, False), ("eks describe-pod-identity-association", 5, 5, False),
            ("eks describe-addon", 5, 10, False), ("eks list-insights", 5, 10, False), ("eks describe-insight", 5, 5, False), ("s3api list-buckets", 5, 5, False),
            ("ecr describe-repositories", CAP + 500, CAP, True), ("ecr describe-images", 5, STORED + 4, False), ("ecr describe-images", CALLS + 5, STORED + CALLS - 1, True),
            ("s3api get-public-access-block", CALLS + 5, CALLS, True), ("s3api get-bucket-policy-status", 5, 5, False), ("s3api get-bucket-acl", 5, 5, False),
            ("s3control get-public-access-block", 5, 1, False), ("ec2 describe-snapshots", 5, 5, False), ("ec2 describe-instance-image-metadata", 5, 5, False),
            ("iam get-account-authorization-details", CAP + 500, CAP, True), ("compute-optimizer get-idle-recommendations", 100, 100, False),
            ("compute-optimizer get-idle-recommendations", 105, 100, True))]
        cases += [(throttled, ((op["Service"], op["Command"]),)) for op in catalog if not op["Lookup"]]
        cases += [(once, ()), (third_page, ()), (trace, ()), (exposed, ()), (expiring, ()), (targets, ()), (roles, ()), (idle, ()), (idle_is_off, ()), (outdated, ()), (vulnerable, ()), (vulnerable_throttled, ()), (registry, ()), (registry_about, ()), (registry_throttled, ()), (profiles, ()), (setup, ())]
        cases = [c for c in cases if all(word in f"{c[0].__name__} {c[1]}" for word in sys.argv[1:])]
        failed = 0
        with ThreadPoolExecutor(max(2, os.cpu_count() // 3)) as pool:
            for (check, args), future in [(c, pool.submit(c[0], *c[1])) for c in cases]:
                ok, detail = future.result()
                failed += not ok
                print(f"{'ok  ' if ok else 'FAIL'}  {check.__name__} {' '.join(args[0]) if args else ''}: {detail}", flush=True)
    sys.exit(f"{failed} failed" if failed else 0)


if __name__ == "__main__":
    main()
