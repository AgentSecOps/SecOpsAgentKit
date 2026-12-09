# Zeek Log Fields and Hunting Queries

Field names are from Zeek 9.0.2 (`scripts/base/protocols/*/main.zeek`). Every log links by `uid`
(connection) and `fuid` (file); Community ID (if loaded) links to other tools.

## Contents

- [Logs and hunting fields](#logs-and-hunting-fields)
- [conn_state and history](#conn_state-and-history)
- [Hunting queries (TSV with zeek-cut)](#hunting-queries-tsv-with-zeek-cut)
- [Hunting queries (JSON with jq)](#hunting-queries-json-with-jq)
- [ATT&CK mapping](#attck-mapping)

## Logs and Hunting Fields

| Log | Key fields | Hunt for |
|---|---|---|
| `conn.log` | `id.orig_h/p`, `id.resp_h/p`, `proto`, `service`, `duration`, `orig_bytes`, `resp_bytes`, `conn_state`, `history`, `local_orig`, `local_resp` | Beacons, long sessions, large uploads, scans, services on odd ports (`service` vs `id.resp_p`) |
| `dns.log` | `query`, `qtype_name`, `rcode_name`, `answers`, `rejected`, `rtt` | Tunnelling (long/unique names, TXT/NULL), DGA (NXDOMAIN bursts), resolvers bypassing internal DNS |
| `http.log` | `method`, `host`, `uri`, `user_agent`, `status_code`, `request_body_len`, `response_body_len`, `username` | Rare user agents, POSTs to raw IPs, web shells (`uri` patterns), executable downloads |
| `ssl.log` | `version`, `cipher`, `server_name`, `established`, `validation_status` (from `validate-certs`), `ssl_history` | Missing or odd SNI, self-signed/invalid certs to external hosts, old TLS versions |
| `x509.log` | Certificate subject, issuer, validity, SAN | Default or self-signed C2 certificates |
| `files.log` | `fuid`, `uid`, `id.*`, `source`, `mime_type`, `filename`, `seen_bytes`, `md5`/`sha1`/`sha256` (with `hash-all-files`) | Executables over HTTP/SMB, hashes to check against threat intel |
| `notice.log` | `note`, `msg`, `src`, `dst`, `sub`, `actions` | Zeek detections (SSH guessing, SQLi, invalid certs, custom notices) |
| `weird.log` | `name`, `addl`, `notice` | Protocol anomalies, evasion, broken sensors (also capture loss) |
| `intel.log` | `seen.indicator`, `seen.where`, `sources` | Hits from the Intel framework feeds |
| `software.log`, `known_*.log` | Software versions, known hosts/services/certs | Asset inventory, new services, vulnerable versions |
| `capture_loss.log`, `stats.log` | `percent_lost`, packet counters | Sensor health: results are incomplete when loss is high |

`files.log` no longer has `tx_hosts`/`rx_hosts`/`conn_uids`; use `uid` and `id.*`.

## conn_state and history

| conn_state | Meaning | Hunting relevance |
|---|---|---|
| `S0` | Attempt, no reply | Scans, dead C2 |
| `S1` | Established, not terminated | Long-running sessions still open at log time |
| `SF` | Normal establishment and termination | Normal |
| `REJ` | Rejected | Scans against closed ports |
| `S2` / `S3` | Close attempt by originator / responder only | Abrupt endings |
| `RSTO` / `RSTR` | Originator / responder sent RST | Resets, port probes |
| `RSTOS0` | SYN then RST, no SYN-ACK | Stealth scans |
| `RSTRH` | Responder SYN-ACK then RST, no SYN seen | Backscatter |
| `SH` / `SHR` | SYN+FIN without SYN-ACK / SYN-ACK+FIN without SYN | Half-open scans |
| `OTH` | Midstream traffic, no SYN | Asymmetric routing or sensor placement |

`history` letters (uppercase = originator, lowercase = responder): `s` SYN, `h` SYN-ACK, `a` ACK,
`d` data, `f` FIN, `r` RST, `c` bad checksum, `g` gap, `t` retransmission, `w` zero window,
`i` inconsistent, `q` multi-flag, `^` direction flipped. `ShADadFf` is a normal TCP session.

## Hunting Queries (TSV with zeek-cut)

`zeek-cut -d` converts timestamps; `-u` prints UTC. Rotated logs are gzip-compressed: use `zcat`.

```bash
# Long connections (> 1 h), longest first
zeek-cut id.orig_h id.resp_h id.resp_p service duration < conn.log | awk '$5 > 3600' | sort -k5 -rn | head

# Top outbound volume by destination (requires Site::local_nets)
zeek-cut id.orig_h id.resp_h orig_bytes local_orig local_resp < conn.log \
  | awk '$4=="T" && $5=="F" {b[$1" "$2]+=$3} END {for (k in b) print b[k], k}' | sort -rn | head

# Services on non-standard ports (e.g. HTTP or SSH not on 80/22)
zeek-cut service id.resp_p < conn.log | awk '($1=="http" && $2!=80) || ($1=="ssh" && $2!=22)' | sort | uniq -c | sort -rn

# Rare HTTP user agents
zeek-cut user_agent < http.log | sort | uniq -c | sort -n | head -20

# Executables transferred (needs hash-all-files for hashes)
zeek-cut ts uid id.orig_h id.resp_h source mime_type filename sha256 < files.log \
  | grep -E 'application/x-dosexec|application/x-executable|application/x-elf'

# TLS without SNI to external hosts
zeek-cut id.orig_h id.resp_h id.resp_p server_name < ssl.log | awk '$4=="-"' | sort | uniq -c | sort -rn | head

# Long or TXT-heavy DNS
zeek-cut id.orig_h query qtype_name < dns.log | awk 'length($2) > 60 || $3=="TXT"' | head

# Pivot from a notice to all logs of one connection
grep -h CAbc123 *.log
```

## Hunting Queries (JSON with jq)

```bash
# Long connections
jq -c 'select(.duration > 3600) | {"id.orig_h", "id.resp_h", "id.resp_p", duration}' conn.log

# NXDOMAIN per client
jq -r 'select(.rcode_name == "NXDOMAIN") | ."id.orig_h"' dns.log | sort | uniq -c | sort -rn | head

# Self-signed or invalid certificates
jq -c 'select(.validation_status != null and .validation_status != "ok") | {server_name, validation_status, "id.resp_h"}' ssl.log
```

Zeek JSON uses flattened dotted keys (`"id.orig_h"`), so quote them in jq.

## ATT&CK Mapping

| Technique | Zeek evidence |
|---|---|
| T1046 Network Service Discovery | `conn.log` many `S0`/`REJ` from one source; `notice.log` scan notices from packages |
| T1071.001 / .004 Web / DNS protocols for C2 | Regular-interval `conn.log` flows; rare user agents; long or unique DNS names |
| T1572 Protocol Tunneling | Long sessions, DNS/ICMP volume, `weird.log` protocol violations |
| T1573 Encrypted Channel | TLS to IPs without SNI, self-signed certs (`x509.log`, `validation_status`) |
| T1041 / T1048 Exfiltration over C2 / alternative protocol | High `orig_bytes` outbound; DNS TXT volume |
| T1568.002 Domain Generation Algorithms | NXDOMAIN bursts per client in `dns.log` |
| T1105 Ingress Tool Transfer | Executables in `files.log` from external hosts |
| T1110 Brute Force | `SSH::Password_Guessing` notices (`detect-bruteforcing`) |
| T1190 Exploit Public-Facing Application | `HTTP::SQL_Injection_Attacker` notices (`detect-sql-injection`), odd `uri` patterns |
| T1021.002 SMB/Admin Shares | `smb_files.log`, `dce_rpc.log` (also the SigmaHQ `product: zeek` rules) |
