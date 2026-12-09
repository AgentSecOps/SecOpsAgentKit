##! Additions for site/local.zeek (Zeek 9.0). Append to local.zeek or save next to it and
##! add `@load ./local-additions`. Then `zeekctl check` (or `zeek -a local`) and `zeekctl deploy`.
##!
##! Also review the stock local.zeek before deploying:
##!  - WARNING: `@load frameworks/files/detect-MHR` can expose hashes of files in your traffic to a
##!    third party (Team Cymru, via DNS TXT lookups under malware.hash.cymru.com). It is OFF in
##!    this configuration: comment that line out, and keep disable-mhr.zeek (loaded below) next
##!    to this file. See disable-mhr.zeek for the details and how to opt in.
##!  - `@load frameworks/files/hash-all-files` (kept) adds md5/sha1/sha256 to files.log locally.

# Team Cymru MHR lookups off by default (third-party disclosure; opt-in only).
@load ./disable-mhr

# Internal address space: drives local_orig/local_resp in conn.log and direction-aware detections.
# With zeekctl, networks.cfg sets this instead.
redef Site::local_nets += { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 };

# Internal DNS zones, needed by protocols/dns/detect-external-names (loaded by local.zeek).
redef Site::local_zones += { "corp.example" };

# JSON logs for SIEM ingestion (zeek-cut works only on TSV; use jq for JSON).
@load policy/tuning/json-logs

# Community ID flow hash in conn.log and notice.log, to pivot between Zeek, Suricata and EDR data.
@load policy/protocols/conn/community-id-logging
@load policy/frameworks/notice/community-id

# Custom detections from this skill.
@load ./detect-dns-tunneling

# Keep HTTP basic-auth passwords out of http.log (default is F; set explicitly so it stays off).
redef HTTP::default_capture_password = F;

# Notice routing: e-mail only the notices someone acts on; everything still goes to notice.log.
# hook Notice::policy(n: Notice::Info)
# 	{
# 	if ( n$note == DNSTunnel::Many_Unique_Subdomains )
# 		add n$actions[Notice::ACTION_EMAIL];
# 	}
