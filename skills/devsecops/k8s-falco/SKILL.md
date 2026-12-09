---
name: k8s-falco
description: >
  Runtime threat detection for Kubernetes, containers and Linux hosts with Falco (CNCF graduated,
  Apache-2.0): deploy with Helm and the modern eBPF driver, understand and tune the stable ruleset
  with the override syntax, write custom rules mapped to MITRE ATT&CK, route alerts with
  Falcosidekick, and summarize JSON alerts for triage. Use when: (1) adding runtime detection to a
  cluster or hosts, (2) writing or tuning Falco rules and exceptions, (3) triaging Falco alerts
  (shells in containers, sensitive file reads, container escapes, fileless execution),
  (4) routing alerts to a SIEM, Slack or webhook, (5) mapping runtime detections to ATT&CK.
version: 0.1.0
maintainer: asrour
category: devsecops
tags: [falco, runtime-security, kubernetes, containers, ebpf, detection, mitre-attack, cncf]
frameworks: [MITRE-ATT&CK, NIST, SOC2, PCI-DSS, CWE]
dependencies:
  tools: [helm, kubectl, python3]
  access: [cluster-admin to install a privileged DaemonSet]
references:
  - https://github.com/falcosecurity/falco
  - https://falco.org/docs/
  - https://github.com/falcosecurity/rules
---

# Runtime Threat Detection with Falco

## Overview

[Falco](https://github.com/falcosecurity/falco) (~9.7k stars, CNCF graduated) watches kernel
syscalls (and plugin sources such as Kubernetes audit logs) and evaluates rules against them in real
time. This skill targets **Falco 0.45.2**, Helm chart **falcosecurity/falco 9.2.2** and the stable
ruleset **falco-rules 5.x**.

Falco detects; it doesn't block. Pair it with preventive controls (Pod Security Admission, policy
engines, `k8s-kube-bench` hardening) and an alert pipeline someone actually watches.

## Quick Start

```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm repo update
helm install falco falcosecurity/falco --version 9.2.2 \
  --namespace falco --create-namespace \
  --set driver.kind=modern_ebpf \
  --set falco.json_output=true \
  --set tty=true

kubectl -n falco rollout status ds/falco

# Trigger a test alert ("Terminal shell in container"), then read it
kubectl run falco-test --image=busybox:1.37 --restart=Never -- sleep 300
kubectl exec falco-test -- sh -c 'id'
kubectl -n falco logs -l app.kubernetes.io/name=falco -c falco --tail=200 \
  | scripts/falco_events_report.py -
kubectl delete pod falco-test
```

## Key Concepts

- **Drivers** (`driver.kind`): `modern_ebpf` (CO-RE probe bundled in the binary, kernel >= 5.8
  with BTF; preferred, no kernel module build), `kmod` (kernel module for older kernels), or
  `auto`. The legacy eBPF probe is gone; don't follow older guides that set `driver.kind=ebpf`.
- **Container metadata**: `container.*` and `k8s.ns.name`/`k8s.pod.name` come from the container
  plugin, which the chart deploys by default (`collectors.containerEngine`).
- **Rules files** load in order; later files can override earlier ones. The chart installs
  `falco_rules.yaml` through falcoctl and loads `customRules` after it.
- **Rule anatomy**: `rule`, `desc`, `condition`, `output`, `priority`, `tags`, plus optional
  `exceptions` and `enabled`. Reusable `macro` and `list` items are shared across files.
- **Priorities** (high to low): EMERGENCY, ALERT, CRITICAL, ERROR, WARNING, NOTICE, INFORMATIONAL,
  DEBUG. `priority` in `falco.yaml` sets the minimum that is emitted.
- **Stable ruleset**: 25 rules by default (shells, sensitive reads, escapes, fileless execution,
  log clearing). Incubating and sandbox rules are opt-in. See
  [`references/stable_rules.md`](references/stable_rules.md) for each rule's MITRE mapping, benign
  causes and when to escalate.

## Core Workflows

### Workflow 1: Deploy for Production

1. Check node kernels (`uname -r`, `/sys/kernel/btf/vmlinux` present) to confirm `modern_ebpf`
2. Install with a values file kept in Git (pinned chart version, `driver.kind`, `json_output`,
   `customRules`, resources, tolerations so the DaemonSet covers all nodes including control plane
   where allowed)
3. Decide rule updates: the chart's falcoctl sidecar follows `falco-rules:5` and checks weekly
   (`falcoctl.config.artifact.follow.every: 168h`). For change-controlled clusters, set
   `falcoctl.artifact.follow.enabled=false` and pin
   `falcoctl.config.artifact.install.refs` to an exact version (e.g. `falco-rules:5.2.0`)
4. Trigger the test alert above on each node pool and confirm it reaches the alert destination
5. Watch Falco's own health: dropped-event warnings (`n_drops`) mean missed syscalls; give the pod
   more CPU or increase `driver.modernEbpf.bufSizePreset`

### Workflow 2: Tune Noisy Rules with Overrides

Never edit `falco_rules.yaml`: updates overwrite it. Put changes in a custom file and use
`override` (available since Falco 0.36):

```yaml
- rule: Terminal shell in container
  condition: and not k8s.ns.name in (shell_allowed_namespaces)
  override:
    condition: append
```

- `append` works for `condition`, `exceptions`, list `items` and macro `condition`; `replace`
  works for those plus `desc`, `output`, `priority`, `tags` and `enabled`
- Prefer `exceptions` (structured field/value tuples) over growing conditions: they are easier to
  review and less likely to open accidental gaps
- Scope every exception to the narrowest combination (process **and** path **and** namespace or
  image); an exception on `proc.name` alone lets an attacker rename a binary to bypass it
- Record why each exception exists and who approved it, as a comment in the rules file

`assets/custom_rules.yaml` shows a condition append, an exceptions append, a priority replace and a
new rule. Validate before deploying:

```bash
falco -V /etc/falco/falco_rules.yaml -V custom_rules.yaml
```

### Workflow 3: Write a Custom Rule

1. Start from an existing macro: `spawned_process`, `open_read`, `container`, and the lists in
   `falco_rules.yaml`
2. Put the cheapest, most selective filter first (`evt.type` / macro, then `container`, then string
   comparisons)
3. Write an `output` that answers triage questions: process and parent, command line, user,
   namespace, pod, image
4. Tag with `mitre_<tactic>` and the technique ID (e.g. `[container, mitre_execution, T1059]`) so
   alerts can be grouped by ATT&CK
5. Validate with `falco -V`, deploy to a staging cluster, reproduce the behaviour, then promote

List available fields with `falco --list=syscall`, and all loaded rules with `falco -L`.

### Workflow 4: Route Alerts

Enable Falcosidekick to fan alerts out to Slack, Teams, webhooks, Loki, Elasticsearch, cloud SIEMs
and more:

```bash
helm upgrade falco falcosecurity/falco --version 9.2.2 -n falco --reuse-values \
  --set falcosidekick.enabled=true \
  --set falcosidekick.config.slack.minimumpriority=warning
```

Put webhook URLs and tokens in a Kubernetes Secret (`falcosidekick.config.existingSecret`), not in
values files or `--set` arguments that end up in shell history and Helm release metadata. Leave
`falcosidekick.webui.enabled=false` unless it is protected by authentication and not exposed
publicly.

### Workflow 5: Triage Alerts

```bash
# Last 24h from all Falco pods, summary by priority, rule, ATT&CK tag, workload and command line
kubectl -n falco logs -l app.kubernetes.io/name=falco -c falco --since=24h --prefix=false \
  | scripts/falco_events_report.py - --output falco-24h.md

# Gate (e.g. after an attack simulation): exit 1 if anything CRITICAL or above fired
scripts/falco_events_report.py events.jsonl --fail-on critical
```

Then work through the questions in `references/stable_rules.md`: who ran it (parent chain, user),
where (namespace, image), correlation with the Kubernetes audit log, containment, and tuning only
after the investigation closes.

## Alert JSON Fields

With `json_output: true` each alert is one line:

| Field | Content |
|---|---|
| `time` | Event time (RFC 3339, nanoseconds) |
| `rule`, `priority`, `source` | Rule name, priority, event source (`syscall`, `k8s_audit`, ...) |
| `output` | Rendered output string |
| `output_fields` | Field values used in the output (`proc.cmdline`, `k8s.pod.name`, ...) |
| `tags` | Rule tags, including MITRE tactic and technique |
| `hostname` | Node that produced the alert |

## Security Considerations

- **Access control**: Falco runs as a privileged DaemonSet (or with specific capabilities for
  `modern_ebpf`, see the chart's `driver.modernEbpf.leastPrivileged`). Restrict who can change the
  `falco` namespace, its values and its rules: editing rules can silently disable detection.
- **Sensitive data handling**: alerts contain command lines, file paths, user names and sometimes
  secrets passed on command lines. Send them only to access-controlled destinations and set
  retention.
- **Tamper resistance**: alert on Falco pods stopping or restarting, forward alerts off-cluster,
  and monitor for the `falco` DaemonSet being deleted (Kubernetes audit log).
- **Supply chain**: pin the chart version, images (`falcosecurity/falco:0.45.2`) and rules
  artifacts; review rule updates before they reach production.
- **Audit logging**: keep Falco alerts with Kubernetes audit logs so investigations can correlate
  `exec`/`attach` with runtime events.
- **Compliance**: runtime monitoring supports PCI DSS 4.0 Req 10.6/11.5 (file integrity and change
  detection), SOC 2 CC7.2, NIST SP 800-53 SI-4 and NIST SP 800-190.

## Bundled Resources

### Scripts (`scripts/`)

- `falco_events_report.py` - Summarizes JSON alerts from files or stdin (by priority, rule, MITRE
  tactic/technique, namespace/pod, top command lines), skips non-JSON log lines, escapes untrusted
  strings in Markdown; `--fail-on <priority>` gate; Markdown or JSON

### References (`references/`)

- `stable_rules.md` - The 25 stable rules with priority, ATT&CK mapping, benign causes, escalation
  criteria and triage questions. Read when triaging an alert or deciding whether to tune a rule

### Assets (`assets/`)

- `custom_rules.yaml` - Override examples (condition append, exceptions append, priority replace)
  and a custom ATT&CK-tagged rule, with Helm and validation commands

## Integration Points

- **k8s-kube-bench**: configuration hardening reduces what Falco has to catch
- **supply-chain-cosign**: "Drop and execute new binary" alerts in signed images point to runtime
  tampering, not a build issue
- **ir-velociraptor**: host-level collection when an alert indicates node compromise
- **detection-sigma**: share ATT&CK coverage reporting across log and runtime detections

## Troubleshooting

- **Driver fails to load**: check kernel version and BTF for `modern_ebpf`; fall back to `kmod`
  only where needed (it requires matching kernel headers or a prebuilt module)
- **`k8s.*` fields are empty**: the container plugin can't reach the runtime socket; check
  `collectors.containerEngine.engines` socket paths for your distribution
- **Too many alerts after install**: tune the top 3 rules from the report with narrow exceptions
  before adding more rules
- **Dropped events**: raise CPU limits, increase the buffer preset, or reduce noisy custom rules

## References

- [Falco documentation](https://falco.org/docs/) (rules, override syntax, outputs)
- [falcosecurity/rules](https://github.com/falcosecurity/rules) and its maturity levels
- [Falco Helm chart](https://github.com/falcosecurity/charts/tree/master/charts/falco)
- [Falcosidekick](https://github.com/falcosecurity/falcosidekick)
- [MITRE ATT&CK for Containers](https://attack.mitre.org/matrices/enterprise/containers/)
