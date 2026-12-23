# 0011 Known vulnerabilities of images

- Status: accepted
- Date: 2026-12-23, registries added the same day with 0.10.0

## Context

bornage could say which images run in a cluster, and which of the workloads the internet reaches. The next question is which of them have a known vulnerability, and which version has the fix.

bornage does not find vulnerabilities and should not start to. Scanners do that, and two of them often have the answer already: the [Trivy Operator](https://github.com/aquasecurity/trivy-operator) writes a report for each workload into the cluster, and [Amazon Inspector](https://docs.aws.amazon.com/inspector/latest/user/scanning-ecr.html) scans what is in Amazon ECR. In a cluster with neither, an agent must still be able to find out, without installing anything there.

The real danger is good news that nobody checked. "No vulnerabilities" can also mean that the scan failed, that it is a month old, that it was about another image with the same tag, or that the scanner did not recognize anything.

## Decision

**Three statuses, and the third is not good news.** An image is `vulnerable`, `none_known` or `not_verified`. `none_known` needs proof: an examination that finished, was read to the end, recognized something in the image, is not older than seven days, and is about an operating system that still gets fixes. Vulnerability databases stop listing problems for a system without support, so Trivy reports zero for `alpine:3.18`. Everything else is `not_verified`, with the reason in `why`. The same holds for one vulnerability: that an image does not have it needs the same proof. While one image is in that state, the report has `partial: true`.

**One source for each image, named in the record.** The order is the Trivy Operator, then Amazon ECR, then a local scan. Findings of two sources are never added up. On one image Trivy listed 170 and Grype 108, so a sum would be nobody's answer.

**The digest that runs decides.** The kubelet reports the digest of what it pulled. A report about the same tag with another digest is not used, because the tag moved. When one side has no digest the tag has to do, and `matched_by` says so. bornage ignores a digest that the kubelet reports for another repository, which happens to images that were loaded by hand.

**The Trivy Operator is read like any other kind**, through one more entry in the ClusterRole. Titles and descriptions are dropped. A cluster without the operator is not an error.

**Amazon ECR is asked only about the registry of the linked target**, because that is the account and the Region the caller allowed. The answer comes from Inspector or from basic scanning, depending on the registry. Basic scanning only covers packages of the operating system and names no fix, and the note says that. Inspector does not scan a list of images for several platforms, so bornage reads the list and asks about the image for the platform of the node. `bornage policy --vulnerable` prints both permissions. They are optional.

**An empty answer of Amazon Inspector is no proof.** For an image in which it recognizes nothing, such as one with a single static binary, Inspector says `ACTIVE`, `SUCCESSFUL` and lists no findings. It says exactly the same about a clean image, and about a vulnerable one in the first minutes after a push. bornage calls all of them `not_verified`, `unconfirmed`. A finding that is closed or suppressed shows that something was recognized, and settles it. So does `--scan`.

**A registry is read from lists, not image by image.** With a target instead of a cluster, `vulnerable` covers every image that the Amazon ECR of that account and Region keeps:

- ECR lists the images. Its answer says nothing about scans that Inspector does, so the state comes from the coverage of Inspector, and the counts from its aggregation by image. For one vulnerability Inspector is asked by name and by related name. With basic scanning ECR has the counts, but can only be asked about one image at a time, so up to 100 are.
- Inspector tells critical, high and medium apart. The rest is `other`.
- The images on a list for several platforms have no tag of their own, neither in ECR nor in Inspector. bornage reads the lists and gives each image the tags of its list, because the tag is what someone builds again. Attestations, signatures and charts are not images and are left out.
- Inspector goes on calling an image active for some minutes after it was deleted. When ECR was read to the end, it decides what exists.
- In a delegated administrator account Inspector answers for the whole organization. Every request names the account of the target, and every row must belong to it.
- `--scan` needs the name of an image here. Downloading a whole registry is never what someone meant.

**A local scan runs only when the caller asks for it**, with `--scan` or `scan: true`. It uses the [Trivy](https://github.com/aquasecurity/trivy) on this machine for the images that are still `not_verified`. bornage does not install Trivy and does not sign in anywhere:

- Private registries work with what `docker login` left, or `podman login` on Linux. bornage never calls `ecr get-login-password`.
- For images in the Amazon ECR of the linked target, in its account and Region, Trivy gets the profile of that target. So it does for the [registry where AWS keeps the add-ons of EKS](https://docs.aws.amazon.com/eks/latest/userguide/add-ons-images.html) in that Region: every EKS cluster runs those images, and AWS only hands them out to a signed-in identity. For everything else it gets an empty AWS configuration, so that the default profile is not used by accident.
- The arguments are fixed. The image name must match a pattern and follows `--`. Trivy starts in `/` and not in the home of the user, because it would read a `trivy.yaml` or `.trivyignore` there, and those can hide findings.
- The age of the vulnerability database counts as the age of the examination. Without a connection to renew it, an old one still finds problems but proves nothing.
- Images are scanned one after the other, because Trivy locks its cache. After five minutes, or `--timeout`, the rest stays `not_verified`. Trivy remembers what it examined, so the next call goes on from there.
- Trivy must be 0.72 or later. [Versions 0.69.4 to 0.69.6 were published by an attacker](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23), and later ones fixed problems that a hostile image or registry could use.

**Counts first.** Without a name there is one record for each image, with the number of different vulnerabilities by severity. `fixable` counts the critical and high ones with a fix. With the name of an image there is one record for each vulnerable package, and with a vulnerability one for each image that has it.

**`outdated` repeats what EKS says.** EKS checks each cluster once a day, for example for APIs that the next version removes, and calls this [cluster insights](https://docs.aws.amazon.com/eks/latest/userguide/cluster-insights.html). bornage lists the ones that do not pass, with the APIs that a client really used. It compares add-ons with the version that EKS installs by default for that Kubernetes version. The newest one would be a stricter and noisier measure.

## Alternatives

- **A database inside bornage**, such as OSV. Matching packages of distributions with advisories is most of the work of a scanner, and doing it badly produces good news.
- **[Grype](https://github.com/anchore/grype) next to Trivy.** One scanner is one set of arguments, errors and minimum versions to keep right. Trivy also writes the reports of the operator, so the numbers have the same origin.
- **`ecr describe-images` for the state of a scan.** It works for basic scanning only. With Inspector the fields are missing, for scanned images too.
- **Whether an image has a newer version.** Tags have no order that holds for every image. It is left out.

## Consequences

- With `--scan`, the machine contacts the registries of the images and the hosts of the Trivy database, and stores one to two gigabytes. Nothing else in bornage does that.
- In 0.9.0 three AWS operations were new, forty-eight in total, and one kind, twenty in total. `bornage policy` gained five actions, all for EKS. The two for ECR in 0.10.0 made it fifty-two, together with [two for `exposed`](0007-exposed.md).
- `bornage policy --vulnerable` prints five optional actions: two that ask ECR about one image, and three for the lists of Inspector.
- Whoever relies on Inspector sees `unconfirmed` for good images too. That is the price of not calling an unreadable one clean.
- Severities are those of the source. The Trivy Operator writes `UNKNOWN` for many that the Trivy command line calls high, about the same image and with the same database. bornage shows them as `unknown` and says that this does not mean low.
- A minimal image without an operating system, whose operator report lists nothing, is `not_verified`: the report does not tell whether anything was recognized. `--scan` can decide it.
- An image can appear twice, with and without a digest, while one of its containers has not started.
