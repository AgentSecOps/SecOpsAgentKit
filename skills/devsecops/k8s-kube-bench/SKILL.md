---
name: k8s-kube-bench
description: >
  CIS Kubernetes Benchmark assessment with kube-bench (Aqua Security, Apache-2.0): run the
  upstream Job on control-plane and worker nodes, select the right benchmark (CIS 1.x, EKS, GKE,
  AKS, OpenShift, k3s, RKE2), summarize and gate on failures, and plan remediation. Use when:
  (1) auditing a cluster's node and control-plane configuration against CIS, (2) producing
  CIS Kubernetes compliance evidence, (3) checking managed clusters (EKS/GKE/AKS) with their
  provider benchmarks, (4) gating cluster builds or node images on benchmark results,
  (5) tracking hardening drift after upgrades.
version: 0.1.0
maintainer: asrour
category: devsecops
tags: [kube-bench, kubernetes, cis-benchmark, hardening, eks, gke, aks, compliance]
frameworks: [NIST, SOC2, PCI-DSS, ISO27001]
dependencies:
  tools: [kubectl, python3]
  access: [cluster-admin to create the Job, node hostPath read access]
references:
  - https://github.com/aquasecurity/kube-bench
  - https://www.cisecurity.org/benchmark/kubernetes
---

# CIS Kubernetes Benchmark with kube-bench

## Overview

[kube-bench](https://github.com/aquasecurity/kube-bench) (~8.3k stars) runs the CIS Kubernetes
Benchmark checks *on the node*: it reads kubelet, API server, etcd, scheduler and controller
manager configuration files and process arguments. This skill targets **v0.17.0** (2026-11).

kube-bench checks node configuration. It does not check workloads (use Checkov or Trivy for
manifests) or runtime behaviour (use `k8s-falco`).

## Quick Start

```bash
# Run the upstream generic Job (auto-detects Kubernetes version and benchmark)
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/v0.17.0/job.yaml
kubectl wait --for=condition=complete job/kube-bench --timeout=300s
kubectl logs job/kube-bench > kube-bench.txt

# JSON for the report script: run the binary inside the same pod spec with --json
kube-bench run --targets node --json --outputfile /tmp/node.json

# Summarize and gate (exit 1 on any FAIL)
scripts/kube_bench_report.py node.json --fail-on fail --scored-only
```

Clean up afterwards: `kubectl delete job kube-bench`.

## Choosing Manifests and Benchmarks

Upstream Job manifests (pin the tag; they set `hostPID: true` and read-only hostPath mounts):

| Platform | Manifest (`.../kube-bench/v0.17.0/<file>`) | Notes |
|---|---|---|
| Self-managed, worker nodes | `job-node.yaml` | `--targets node` |
| Self-managed, control plane | `job-master.yaml` | Schedules on control-plane nodes (tolerations) |
| Generic (auto) | `job.yaml` | Detects targets present on the node |
| Amazon EKS | `job-eks.yaml` | EKS benchmark; `job-eks-stig.yaml` for the DISA STIG profile |
| Google GKE | `job-gke.yaml` | GKE benchmark (control plane is managed) |
| Azure AKS | `job-aks.yaml` | AKS benchmark |
| Alibaba ACK / IBM IKS / TKGI | `job-ack.yaml`, `job-iks.yaml`, `job-tkgi.yaml` | Provider benchmarks |

Benchmark selection is automatic from the Kubernetes version; override with `--benchmark`
(e.g. `cis-1.10`, `cis-1.12`, `eks-1.8.0`, `gke-1.9.0`, `aks-1.8`, `rh-1.9`, `k3s-cis-1.11`,
`rke2-cis-1.9`) or `--version`, never both. The full list is the `cfg/` directory of the release.

## Core Workflows

### Workflow 1: Self-Managed Cluster Assessment

1. Run `job-master.yaml` once per control-plane node pool and `job-node.yaml` for each worker pool
   (DaemonSet-style coverage: one Job run per distinct node configuration)
2. Collect JSON (`--json --outputfile`) or logs from each pod
3. `scripts/kube_bench_report.py master.json node-*.json --format markdown`
4. Fix FAIL results first, scored before unscored; review WARN results (often manual checks)
5. Re-run after changes and keep both reports as evidence

### Workflow 2: Managed Clusters (EKS, GKE, AKS)

The provider operates the control plane, so only worker-node and provider-specific sections apply.
Use the provider manifest, and map remaining controls to the provider's shared-responsibility
documentation instead of marking them failed.

### Workflow 3: Gate Node Images or Cluster Builds

```bash
kube-bench run --targets node --benchmark cis-1.10 --json --outputfile node.json --exit-code 1
scripts/kube_bench_report.py node.json --fail-on fail --scored-only --output kube-bench.md
```

`--exit-code` sets kube-bench's own exit status when checks fail (default 0); the report script
gives a severity-aware gate and a Markdown summary for the pipeline.

### Workflow 4: Exceptions

Use `--skip` (comma-separated check IDs or groups) only for documented, approved exceptions, and
record the reason and expiry in the change ticket. Prefer fixing configuration over skipping.

## Common FAIL Results and Fixes

| Check area | Typical finding | Fix |
|---|---|---|
| Kubelet (4.2.x) | Anonymous auth enabled, AlwaysAllow authorization, read-only port open | Kubelet config: `authentication.anonymous.enabled: false`, `authorization.mode: Webhook`, `readOnlyPort: 0` |
| API server (1.2.x) | Missing audit logging, insecure admission plugins | `--audit-log-path`, audit policy, enable `NodeRestriction` |
| etcd (2.x) | Client cert auth or peer TLS missing | `--client-cert-auth=true`, peer TLS flags |
| File permissions (1.1.x, 4.1.x) | Config files writable by group/others | `chmod 600` and `root:root` on kubeconfigs and manifests |
| Policies (5.x) | Default service account tokens, missing network policies | Usually manual (WARN); address with workload policies |

Always apply the remediation text printed for the specific check and benchmark version.

## Security Considerations

- **Access control**: the Job needs permission to create pods with `hostPID` and hostPath mounts,
  which Pod Security Admission blocks in `restricted`/`baseline` namespaces. Run it in a dedicated
  namespace labelled `pod-security.kubernetes.io/enforce=privileged`, delete it afterwards, and keep
  the mounts read-only as in the upstream manifests.
- **Sensitive data handling**: output includes file paths, process arguments and sometimes
  configuration values; store reports with restricted access.
- **Supply chain**: use the pinned image tag from the manifest (`aquasec/kube-bench:v0.17.0`) or a
  digest; don't apply manifests from `main`.
- **Audit logging**: the Job's creation and pod exec are visible in Kubernetes audit logs; notify the
  SOC before scanning production clusters.
- **Compliance**: CIS Kubernetes Benchmark results support PCI DSS 4.0 Req 2.2, SOC 2 CC6/CC7,
  ISO 27001:2022 A.8.9 and NIST SP 800-190 container platform guidance.

## Bundled Resources

### Scripts (`scripts/`)

- `kube_bench_report.py` - Summarizes one or more `--json` results (counts, failures with node type
  and scored flag, first remediation line); `--fail-on fail|warn`, `--scored-only`; Markdown or JSON

## Integration Points

- **k8s-falco**: runtime detection complements configuration checks
- **cspm-prowler**: `prowler kubernetes` adds API-level checks and other frameworks
- **iac-checkov / sca-trivy**: workload manifest checks
- **vuln-defectdojo**: kube-bench results can be imported (JUnit or JSON) for tracking

## References

- [kube-bench](https://github.com/aquasecurity/kube-bench) and its `docs/` directory
- [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes)
- [NIST SP 800-190](https://csrc.nist.gov/publications/detail/sp/800-190/final)
