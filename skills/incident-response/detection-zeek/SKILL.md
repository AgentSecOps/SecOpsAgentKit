---
name: detection-zeek
description: >
  Network security monitoring and threat hunting with Zeek (BSD-licensed): turn live traffic or
  pcaps into structured protocol logs (conn, dns, http, ssl, files, notice, weird), hunt for C2
  beaconing, DNS tunnelling, DGA, scanning and exfiltration, write Zeek detection scripts that raise
  notices, and feed logs to a SIEM and Sigma. Use when: (1) investigating a pcap during an incident,
  (2) deploying a Zeek sensor on a SPAN/TAP, (3) hunting for C2, tunnelling or exfiltration in Zeek
  logs, (4) writing or tuning Zeek scripts and notices, (5) correlating network evidence with
  endpoint data and Sigma rules.
version: 0.1.1
maintainer: asrour
category: incident-response
tags: [zeek, nsm, network-forensics, threat-hunting, pcap, dns, c2, beaconing, mitre-attack]
frameworks: [MITRE-ATT&CK, NIST, PCI-DSS, SOC2]
dependencies:
  tools: [zeek, zeek-cut, python3]
  access: [packet capture on a SPAN/TAP interface, or read access to pcaps]
references:
  - https://github.com/zeek/zeek
  - https://docs.zeek.org/
---

# Network Security Monitoring with Zeek

## Overview

[Zeek](https://github.com/zeek/zeek) (~8.3k stars) is a passive network monitor: it parses traffic
into transaction logs linked by connection `uid`, and runs an event-driven scripting language for
detections. This skill targets **Zeek 9.0.2** (8.0.x still receives fixes).

Zeek complements, rather than replaces, signature IDS (Suricata) and full packet capture: logs are
compact enough to keep for months, and pcaps answer what the logs can't.

## Quick Start

```bash
# Keep third-party hash lookups off (see the warning below)
cp <skill-dir>/assets/disable-mhr.zeek .

# Official container image (multi-arch); read a pcap with the site policy
docker run --rm -v "$PWD:/pcap" -w /pcap zeek/zeek:9.0.2 \
  zeek -C -r capture.pcap local ./disable-mhr.zeek

ls *.log          # conn.log dns.log http.log ssl.log files.log x509.log notice.log weird.log ...

# Quick look
zeek-cut -d ts id.orig_h id.resp_h id.resp_p service duration < conn.log | head
cat notice.log | zeek-cut -d ts note msg src dst

# Hunt summary: beacons, long connections, outbound volume, scans, DNS tunnelling, NXDOMAIN
scripts/zeek_hunt.py conn.log dns.log --output hunt.md
```

`-C` ignores bad checksums, which is common in captures taken on hosts with NIC offloading. Without
it, Zeek drops those packets and the logs are incomplete.

> **Warning: third-party hash lookups are off by default in this skill.** Zeek's stock
> `local.zeek` loads `frameworks/files/detect-MHR`. With it active, Zeek sends the SHA-1 of every
> executable, CAB, PDF, Flash, Java/JAR and MP4 file seen in the traffic to Team Cymru's Malware
> Hash Registry as DNS queries (`<sha1>.malware.hash.cymru.com`). That can tell Team Cymru, and
> every DNS resolver on the path, which files crossed your network and when. Every `local` command
> in this skill therefore also loads `assets/disable-mhr.zeek`, which stops the lookups. Enable them
> only as an explicit decision by the user or their organization: keep the `@load` line in
> `local.zeek` and stop loading `disable-mhr.zeek`. Never enable them on the user's behalf.

## Core Workflows

### Workflow 1: Incident pcap Analysis

1. Record the pcap's hash and chain of custody before processing; work on a copy
2. Run `zeek -C -r capture.pcap local ./disable-mhr.zeek` in an empty directory (one directory per
   pcap)
3. Check sensor health first: `weird.log` (truncated or ACK-only traffic), and `conn.log` `history`
   for gaps (`g`)
4. Read `notice.log`, then run `scripts/zeek_hunt.py conn.log dns.log`
5. Pivot on each lead by `uid` across logs (`grep -h <uid> *.log`) and by host
6. Extract files only when needed (see Workflow 4) and hash them
7. Map findings to ATT&CK with [`references/log_hunting.md`](references/log_hunting.md)

Only one `-r` file is allowed per run; merge pcaps first (`mergecap -w all.pcap *.pcap`) or loop.

### Workflow 2: Deploy a Sensor

1. Install from the official packages (docs.zeek.org "Get Zeek": OBS binary repositories) or the
   `zeek/zeek` image, pinned to a version
2. Feed it from a SPAN or TAP on a dedicated, IP-less capture interface
3. Configure with ZeekControl (`zeekctl`, shipped with Zeek): `node.cfg` (interfaces, workers),
   `networks.cfg` (internal ranges), `zeekctl.cfg` (log rotation and retention)
4. Turn off MHR lookups: comment out the stock line, and copy `assets/disable-mhr.zeek` into the
   site directory as a second safeguard (`local-additions.zeek` loads it):
   ```bash
   sed -i.bak 's|^@load frameworks/files/detect-MHR|# @load frameworks/files/detect-MHR|' \
     "$(zeek-config --site_dir)/local.zeek"
   ```
5. Edit `site/local.zeek` using `assets/local-additions.zeek` (JSON logs, Community ID, internal
   networks and zones, custom detections, MHR off), then `zeekctl check` and `zeekctl deploy`
6. Watch `capture_loss.log` and `stats.log`: above roughly 1% loss, add workers (AF_PACKET fanout),
   CPU pinning, or filter high-volume trusted traffic with a BPF
7. Ship logs (JSON) to the SIEM; keep raw logs for the retention period

For a quick test without ZeekControl: `zeek -i <iface> local ./disable-mhr.zeek` (stops when the
terminal closes).

### Workflow 3: Hunt in Existing Logs

```bash
# Rotated logs for one day, compressed
scripts/zeek_hunt.py /opt/zeek/logs/2026-12-01/conn.*.log.gz /opt/zeek/logs/2026-12-01/dns.*.log.gz

# Stricter beacon detection (more connections, tighter interval jitter)
scripts/zeek_hunt.py conn.log --min-connections 50 --max-jitter 0.1 --format json
```

Then confirm each candidate manually: who owns the source host, what the destination is (passive
DNS, TLS SNI and certificate), and whether the pattern exists on other hosts. Common false positives:
NTP, software updaters, monitoring agents, and CDN-heavy apps (beacons); backups (volume); vulnerability
scanners (scans); security products and CDNs that encode data in DNS names (tunnelling).

More `zeek-cut` and `jq` queries, plus `conn_state`/`history` meanings, are in
[`references/log_hunting.md`](references/log_hunting.md).

### Workflow 4: File Extraction

```bash
zeek -C -r capture.pcap local ./disable-mhr.zeek policy/frameworks/files/extract-all-files
ls extract_files/
```

Extracted files are attacker-controlled: write them to an isolated, non-executable location, never
open them on the analysis host, and hash them (`sha256sum`) before sharing. On live sensors, don't
extract all files; limit by MIME type and size in a custom `file_sniff` handler.

### Workflow 5: Write a Detection Script

`assets/detect-dns-tunneling.zeek` is a complete example:

- `module` plus `export { redef enum Notice::Type += { ... }; option ...; }` for tunable settings
- Event handlers (`dns_request`) with cheap checks first
- `SumStats` for thresholds over time windows (unique subdomains per client and domain)
- `NOTICE(Notice::Info($note=..., $msg=..., $conn=c, $identifier=...))`, where `$identifier`
  suppresses duplicates for `Notice::default_suppression_interval` (1 h)

```bash
zeek -a ./detect-dns-tunneling.zeek                                  # parse check only
zeek -C -r sample.pcap local ./disable-mhr.zeek ./detect-dns-tunneling.zeek   # test on known traffic
```

Route actionable notices with a `hook Notice::policy` (e-mail, or drop noisy ones) instead of
editing the detection. The asset was written against v9.0.2 sources and idioms but not executed in
this repository: run both commands above before deploying it.

Community packages are installed with `zkg` (Zeek package manager, bundled). Review a package's
scripts before installing; packages run with the sensor's privileges.

### Workflow 6: Sigma and SIEM Correlation

There is no Sigma-to-Zeek-script backend: `sigma convert -t zeek` doesn't exist. SigmaHQ instead
ships rules with `logsource: product: zeek` (`rules/network/zeek/`, e.g. DNS mining pools, Cobalt
Strike default certificate, PetitPotam RPC, PsExec over SMB). Convert them with the backend for the
SIEM that stores your Zeek logs, using the `detection-sigma` skill:

```bash
sigma convert -t splunk --without-pipeline rules/network/zeek/zeek_dns_mining_pools.yml
```

The rules use Zeek field names (`query`, `id.orig_h`). `--without-pipeline` keeps them unchanged,
which is right when the SIEM indexes Zeek JSON fields as-is; otherwise apply a processing pipeline
that maps them to the SIEM's schema (e.g. ECS).

## Security Considerations

- **Sensitive data handling**: logs contain IPs, hostnames, URLs, user agents, e-mail metadata,
  certificate details and usernames (`http.log` `username`). Treat them as personal data under GDPR,
  restrict access, and set retention. Keep `HTTP::default_capture_password = F`.
- **Third-party lookups (off by default)**: the stock `local.zeek` loads `detect-MHR`, which can
  expose hashes of files in your traffic to Team Cymru and to DNS resolvers. This skill keeps it off
  (commented-out line plus `disable-mhr.zeek`). Enabling it is the user's decision; state the
  disclosure and ask before suggesting it.
- **Access control**: capture requires root or `CAP_NET_RAW`/`CAP_NET_ADMIN`. ZeekControl can run
  Zeek as an unprivileged user with capabilities set on the binary. Restrict sensor logins, and
  never give the capture interface an IP address.
- **Legal authorization**: monitor only networks you are authorized to monitor; follow the
  organization's monitoring policy and works-council or privacy requirements.
- **Evidence integrity**: hash pcaps and keep originals read-only; record Zeek version and scripts
  used so results can be reproduced.
- **Audit logging**: log sensor configuration changes (`zeekctl deploy` history, scripts in Git)
  and who accessed raw logs.
- **Compliance**: supports PCI DSS 4.0 Req 10 (log review) and 11.5 (intrusion detection),
  SOC 2 CC7.2, NIST SP 800-94 and NIST SP 800-53 SI-4.

## Bundled Resources

### Scripts (`scripts/`)

- `zeek_hunt.py` - Hunts `conn.log`/`dns.log` (TSV or JSON, gzip OK): beaconing (interval jitter),
  long connections, outbound volume, scanners, DNS tunnelling (unique subdomains and entropy), long
  queries and NXDOMAIN bursts, each with ATT&CK IDs; tunable thresholds; Markdown or JSON;
  `--fail-on-findings`

### References (`references/`)

- `log_hunting.md` - Log field guide, `conn_state` and `history` codes, `zeek-cut`/`jq` hunting
  queries and the ATT&CK mapping. Read when hunting or explaining a log record

### Assets (`assets/`)

- `detect-dns-tunneling.zeek` - Notice-raising detection script (long queries, unique subdomains
  via SumStats) with tunable options
- `local-additions.zeek` - Site settings: internal networks and zones, JSON logs, Community ID,
  password capture off, MHR lookups off, notice routing example
- `disable-mhr.zeek` - Keeps Team Cymru MHR hash lookups off even when the stock `local.zeek` still
  loads `detect-MHR`; documents the disclosure and how to opt in

## Integration Points

- **analysis-tshark** (offsec): capture or slice pcaps, then analyze them with Zeek
- **detection-sigma**: SigmaHQ `product: zeek` rules converted for the SIEM
- **forensics-osquery / ir-velociraptor**: confirm network leads on the endpoints involved
- **k8s-falco**: runtime alerts plus Zeek egress logs for container compromise investigations

## Troubleshooting

- **Empty or tiny logs from a pcap**: add `-C` (checksum offloading), and check `weird.log`
- **`local_orig` is always `F`**: `Site::local_nets` (or `networks.cfg`) is not set
- **High capture loss**: more workers, AF_PACKET fanout, BPF filtering of bulk trusted traffic
- **`zeek-cut` prints nothing**: logs are JSON; use `jq`

## References

- [Zeek documentation](https://docs.zeek.org/) (log formats, scripting, frameworks)
- [Zeek package source](https://packages.zeek.org/)
- [SigmaHQ Zeek rules](https://github.com/SigmaHQ/sigma/tree/master/rules/network/zeek)
- [NIST SP 800-94](https://csrc.nist.gov/publications/detail/sp/800-94/final)
