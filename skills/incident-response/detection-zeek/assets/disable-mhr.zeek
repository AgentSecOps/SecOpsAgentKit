##! Keep Team Cymru Malware Hash Registry (MHR) lookups OFF. Load this after local.zeek.
##!
##! WARNING - third-party disclosure: Zeek's stock site/local.zeek contains
##!   @load frameworks/files/detect-MHR
##! With that line active, Zeek sends the SHA-1 of every executable, CAB, PDF, Flash, Java/JAR
##! and MP4 file it sees in your traffic to Team Cymru, as DNS TXT queries for
##! <sha1>.malware.hash.cymru.com. Team Cymru and every DNS resolver on the path learn which
##! files crossed your network and when. Only enable it if your organization accepts that.
##!
##! Off by default, in two layers:
##!  1. Comment out the line in local.zeek (do this on every sensor):
##!       sed -i.bak 's|^@load frameworks/files/detect-MHR|# @load frameworks/files/detect-MHR|' \
##!         "$(zeek-config --site_dir)/local.zeek"
##!  2. Load this file after local.zeek, so lookups stay off even if the line comes back
##!     (package upgrades, a fresh container image):
##!       zeek -C -r capture.pcap local ./disable-mhr.zeek
##!     or, on a sensor, `@load ./disable-mhr` at the end of local.zeek.
##!
##! To enable MHR lookups (an explicit decision): keep the @load line in local.zeek AND stop
##! loading this file.

# Only acts when detect-MHR is loaded. Lookups happen only for files whose detected MIME type
# matches match_file_types. MIME types come from Zeek's content sniffing, not from senders, and
# never contain this string, so no lookup is ever made.
@ifdef ( TeamCymruMalwareHashRegistry::match_file_types )
redef TeamCymruMalwareHashRegistry::match_file_types = /zeek-mhr-lookups-disabled/;
@endif
