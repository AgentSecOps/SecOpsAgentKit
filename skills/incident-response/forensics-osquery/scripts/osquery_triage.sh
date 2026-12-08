#!/usr/bin/env bash
#
# osquery incident response triage: collects volatile artifacts as one JSON document.
#
# Usage: ./osquery_triage.sh [--output FILE]
#   Without --output the JSON is printed to stdout. With --output the file is
#   written with mode 600 and its SHA-256 is printed for chain of custody.
#
# Every query runs independently: a failing or unsupported table yields [] and
# is listed under "collection_errors", so the evidence file is always valid JSON.

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

OUTPUT=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o|--output) OUTPUT="${2:?--output needs a file}"; shift 2 ;;
        -h|--help)   sed -n '3,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)           echo "Unknown option: $1" >&2; exit 2 ;;
    esac
done

for tool in osqueryi python3; do
    if ! command -v "$tool" &>/dev/null; then
        echo -e "${RED}[ERROR]${NC} $tool not found" >&2
        exit 2
    fi
done
if [[ $EUID -ne 0 ]]; then
    echo -e "${YELLOW}[WARNING]${NC} Not running as root: some tables will be incomplete" >&2
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

collect() {
    local name="$1" sql="$2"
    echo -e "${GREEN}[*]${NC} $name" >&2
    if ! osqueryi --json "$sql" > "$WORK/$name.json" 2> "$WORK/$name.err"; then
        echo '[]' > "$WORK/$name.json"
        echo -e "${YELLOW}[WARNING]${NC} $name failed: $(head -c 200 "$WORK/$name.err")" >&2
    fi
}

collect system_info "SELECT * FROM system_info;"
collect processes "SELECT pid, name, path, cmdline, cwd, uid, gid, euid, egid, parent, pgroup, state, on_disk, start_time FROM processes ORDER BY start_time DESC;"
collect network_connections "SELECT p.pid, p.name, p.path, p.cmdline, s.local_address, s.local_port, s.remote_address, s.remote_port, s.protocol, s.state FROM processes p JOIN process_open_sockets s ON p.pid = s.pid WHERE s.remote_address NOT IN ('127.0.0.1', '::1', '0.0.0.0', '::', '');"
collect listening_ports "SELECT l.pid, l.port, l.protocol, l.address, l.family, p.name, p.path, p.cmdline FROM listening_ports l LEFT JOIN processes p ON l.pid = p.pid WHERE l.address NOT IN ('127.0.0.1', '::1');"
collect logged_in_users "SELECT * FROM logged_in_users;"
collect users "SELECT uid, gid, username, description, directory, shell FROM users;"
collect processes_deleted_binary "SELECT pid, name, path, cmdline, parent FROM processes WHERE on_disk = 0;"
collect recent_tmp_files "SELECT path, filename, size, mtime, ctime, atime, uid, gid, mode FROM file WHERE (path LIKE '/tmp/%' OR path LIKE '/var/tmp/%') AND mtime > (strftime('%s', 'now') - 3600);"
collect last_logins "SELECT * FROM last;"

case "$(uname -s)" in
    Linux)
        collect kernel_modules "SELECT name, size, used_by, status FROM kernel_modules;"
        collect crontab "SELECT * FROM crontab;"
        collect systemd_units "SELECT id, description, load_state, active_state, sub_state, fragment_path FROM systemd_units WHERE active_state = 'active';"
        collect installed_packages "SELECT name, version, arch FROM deb_packages UNION ALL SELECT name, version, arch FROM rpm_packages;"
        ;;
    Darwin)
        collect launchd "SELECT name, path, program, program_arguments, run_at_load, keep_alive FROM launchd;"
        collect startup_items "SELECT * FROM startup_items;"
        collect crontab "SELECT * FROM crontab;"
        ;;
esac

ASSEMBLE=(python3 - "$WORK")
assemble() {
    "${ASSEMBLE[@]}" <<'PY'
import json, os, socket, sys
from datetime import datetime, timezone
work = sys.argv[1]
doc = {"triage_timestamp": datetime.now(timezone.utc).isoformat(),
       "hostname": socket.gethostname(), "collection_errors": {}}
for name in sorted(f[:-5] for f in os.listdir(work) if f.endswith(".json")):
    try:
        with open(os.path.join(work, name + ".json")) as f:
            doc[name] = json.load(f)
    except ValueError as e:
        doc[name] = []
        doc["collection_errors"][name] = f"invalid osquery output: {e}"
    err_path = os.path.join(work, name + ".err")
    if os.path.exists(err_path) and os.path.getsize(err_path):
        doc["collection_errors"].setdefault(name, open(err_path).read().strip()[:500])
json.dump(doc, sys.stdout, indent=2)
sys.stdout.write("\n")
PY
}

if [[ -n "$OUTPUT" ]]; then
    (umask 077 && assemble > "$OUTPUT")
    if command -v sha256sum &>/dev/null; then HASH=$(sha256sum "$OUTPUT" | awk '{print $1}')
    else HASH=$(shasum -a 256 "$OUTPUT" | awk '{print $1}'); fi
    echo -e "${GREEN}[+]${NC} Evidence written to $OUTPUT" >&2
    echo -e "${GREEN}[+]${NC} SHA-256: $HASH (record it in your chain-of-custody log)" >&2
else
    assemble
fi
