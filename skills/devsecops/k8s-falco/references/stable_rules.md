# Falco Stable Rules: Triage Guide

All 25 rules in `rules/falco_rules.yaml` of
[falcosecurity/rules `falco-rules-5.2.0`](https://github.com/falcosecurity/rules/blob/falco-rules-5.2.0/rules/falco_rules.yaml)
(the `falco-rules:5` artifact the Helm chart installs). Priorities and MITRE tags come from the file.
Incubating and sandbox rules live in separate files and are not loaded by default.

## Contents

- [Rules by tactic](#rules-by-tactic)
- [Triage questions](#triage-questions)

## Rules by Tactic

| Rule | Priority | MITRE | Usual benign cause | Treat as an incident when |
|---|---|---|---|---|
| **Execution** | | | | |
| Terminal shell in container | NOTICE | T1059 | `kubectl exec` by an operator, debug sessions | No matching change ticket or audit-log `exec` by a known user |
| Run shell untrusted | NOTICE | T1059.004 | Entrypoint scripts of some images | Parent is a web server, runtime or app process |
| Netcat Remote Code Execution in Container | WARNING | T1059 | Rare | Almost always (`nc -e` / `-c`) |
| Redirect STDOUT/STDIN to Network Connection in Container | NOTICE | T1059 | Rare | Shell with stdio on a socket: reverse shell pattern |
| Execution from /dev/shm | WARNING | T1059.004 | Some JIT runtimes | Unknown binary or script |
| System user interactive | INFO | T1059 | Maintenance scripts | Service account (`www-data`, `nobody`) gets an interactive shell |
| Disallowed SSH Connection Non Standard Port | NOTICE | T1059 | Bastions on odd ports | Outbound SSH from a workload pod |
| **Credential access** | | | | |
| Read sensitive file untrusted | WARNING | T1555 | Agents reading `/etc/shadow`, PAM tooling | Process is not a known auth or agent binary |
| Read sensitive file trusted after startup | WARNING | T1555 | Trusted daemon reloads | Daemon reads it long after start with no reload |
| Directory traversal monitored file read | WARNING | T1555 | None expected | Path contains `../` reaching `/etc`: often an app vulnerability (CWE-22) |
| Search Private Keys or Passwords | WARNING | T1552.001 | Admin `grep`/`find` | `find`/`grep` for `id_rsa`, `password` in a workload |
| Find AWS Credentials | WARNING | T1552 | Rare | Searching for `.aws/credentials`, `aws_access_key_id` |
| Create Symlink Over Sensitive Files | WARNING | T1555 | Rare | Link to `/etc/shadow`, `/etc/sudoers` etc. |
| Create Hardlink Over Sensitive Files | WARNING | T1555 | Rare | Same as above |
| Packet socket created in container | NOTICE | T1557.002 | CNI and network tooling | Application pod opens `AF_PACKET` (sniffing, ARP spoofing) |
| **Privilege escalation / escape** | | | | |
| Detect release_agent File Container Escapes | CRITICAL | T1611 | None | Always: cgroup v1 escape technique |
| Debugfs Launched in Privileged Container | WARNING | T1611 | Rare | Host disk access from a privileged pod |
| PTRACE attached to process | WARNING | T1055.008 | Debuggers, profilers in dev | Production pod, or the target is another process's memory |
| **Persistence** | | | | |
| Drop and execute new binary in container | CRITICAL | TA0003 | Images that self-update or compile at runtime | Binary not in the image's lower layer (written after start) |
| Linux Kernel Module Injection Detected | WARNING | TA0003 | Driver installs on nodes | `insmod`/`modprobe` from a container |
| **Defense evasion** | | | | |
| Fileless execution via memfd_create | CRITICAL | T1620 | Some runtimes and packers | Unknown process executing from memfd |
| Clear Log Activities | WARNING | T1070 | Log rotation tools | Truncating `/var/log/*` or shell history |
| PTRACE anti-debug attempt | NOTICE | T1622 | Rare | Process uses `PTRACE_TRACEME` |
| **Discovery / impact** | | | | |
| Contact K8S API Server From Container | NOTICE | T1565 (as tagged upstream) | Operators, controllers, CI | Workload with no reason to call the API server |
| Remove Bulk Data from Disk | WARNING | T1485 | Cleanup jobs | `shred`/`dd` against data volumes |

## Triage Questions

1. **Who**: `user.name`, `user.loginuid`, `proc.pname`/`proc.aname[2]`. A shell under a web server is
   very different from one under `runc` started by `kubectl exec`.
2. **Where**: `k8s.ns.name`, `k8s.pod.name`, `container.image.repository`. Check whether the image is
   expected to contain this binary at all.
3. **Correlate**: Kubernetes audit log (`exec`, `attach`, new RoleBindings), image provenance
   (`supply-chain-cosign`), and network egress from the pod at the same time.
4. **Contain** (with approval): label the pod for a deny-all NetworkPolicy, cordon the node, and
   capture evidence before deleting the pod; deletion destroys the container filesystem.
5. **Tune** only after the investigation: add a narrow exception (process + path + namespace) via
   `override`, never `enabled: false` for a whole rule unless it is replaced.
