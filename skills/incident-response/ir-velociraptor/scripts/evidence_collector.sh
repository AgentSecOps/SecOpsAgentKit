#!/usr/bin/env bash
#
# Build Velociraptor offline collectors for evidence collection without a server.
#
# Writes a collector spec per platform and runs `velociraptor collector <spec>`,
# which produces a standalone collector binary to run on the target host.
# Nothing is collected from the machine running this script.

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

VELOCIRAPTOR_BIN="${VELOCIRAPTOR_BIN:-velociraptor}"
OUTPUT_DIR="${OUTPUT_DIR:-./collectors}"
COLLECTION_TYPE="standard"
PLATFORM="windows"
COLLECTOR_NAME="collector"
CUSTOM_ARTIFACTS=""
ENCRYPT_CERT=""
VERBOSE=false

print_info()    { echo -e "${BLUE}[INFO]${NC} $1"; }
print_success() { echo -e "${GREEN}[SUCCESS]${NC} $1"; }
print_warning() { echo -e "${YELLOW}[WARNING]${NC} $1" >&2; }
print_error()   { echo -e "${RED}[ERROR]${NC} $1" >&2; }

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Build Velociraptor offline collectors (run them on the target host, not here).

OPTIONS:
    -t, --type TYPE          standard, forensic, triage, custom (default: standard)
    -p, --platform PLATFORM  windows, linux, macos, all (default: windows)
    -a, --artifacts LIST     Comma-separated artifacts (required for --type custom)
    -o, --output DIR         Output directory (default: ./collectors)
    -n, --name NAME          Collector name prefix (default: collector)
    -e, --encrypt-cert FILE  Encrypt collections to this X.509 certificate (recommended)
    -b, --binary FILE        Velociraptor binary (default: velociraptor in PATH)
    -v, --verbose            Verbose collector output
    -h, --help               Show this help

TYPES:
    triage    Process, network and service snapshot (fast)
    standard  Triage plus persistence and account artifacts
    forensic  Standard plus event logs, prefetch/MFT (Windows) or shell history (Linux/macOS)
    custom    Exactly the artifacts given with --artifacts

EXAMPLES:
    $(basename "$0") --type standard --platform windows --encrypt-cert ir-team.pem
    $(basename "$0") --type triage --platform all --output /cases/1234/collectors
    $(basename "$0") --type custom --platform linux --artifacts "Linux.Sys.Pslist,Linux.Sys.Crontab"
EOF
}

# Artifact names verified against Velocidex/velociraptor artifacts/definitions
artifacts_for() {
    local os="$1" type="$2"
    if [ "$type" = "custom" ]; then
        echo "$CUSTOM_ARTIFACTS"
        return
    fi
    case "$os:$type" in
        Windows:triage)   echo "Generic.Client.Info,Windows.System.Pslist,Windows.Network.Netstat,Windows.System.Services" ;;
        Windows:standard) echo "Generic.Client.Info,Windows.System.Pslist,Windows.Network.NetstatEnriched,Windows.System.Services,Windows.Sys.StartupItems,Windows.System.TaskScheduler,Windows.Persistence.PermanentWMIEvents" ;;
        Windows:forensic) echo "$(artifacts_for Windows standard),Windows.EventLogs.Evtx,Windows.Forensics.Prefetch,Windows.Registry.RecentDocs,Windows.NTFS.MFT" ;;
        Linux:triage)     echo "Generic.Client.Info,Linux.Sys.Pslist,Linux.Network.Netstat,Linux.Sys.Users" ;;
        Linux:standard)   echo "$(artifacts_for Linux triage),Linux.Sys.Crontab,Linux.Ssh.AuthorizedKeys,Linux.Sys.LastUserLogin" ;;
        Linux:forensic)   echo "$(artifacts_for Linux standard),Linux.Sys.BashHistory,Linux.Syslog.SSHLogin,Generic.System.HostsFile" ;;
        MacOS:triage)     echo "Generic.Client.Info,Generic.System.Pstree,MacOS.Network.Netstat,MacOS.System.Users" ;;
        MacOS:standard)   echo "$(artifacts_for MacOS triage),MacOS.Detection.Autoruns,MacOS.System.Packages" ;;
        MacOS:forensic)   echo "$(artifacts_for MacOS standard),MacOS.Forensics.FSEvents,MacOS.System.QuarantineEvents,MacOS.Detection.InstallHistory" ;;
        *) print_error "Unknown collection type: $type"; exit 1 ;;
    esac
}

write_spec() {
    local os="$1" spec="$2" artifacts="$3"
    {
        echo "OS: $os"
        echo "Artifacts:"
        local artifact
        IFS=',' read -ra items <<< "$artifacts"
        for artifact in "${items[@]}"; do
            artifact="$(echo "$artifact" | tr -d '[:space:]')"
            if ! [[ "$artifact" =~ ^[A-Za-z0-9_.]+$ ]]; then
                print_error "Invalid artifact name: $artifact"
                exit 1
            fi
            echo "  $artifact: {}"
        done
        echo "Target: ZIP"
        if [ -n "$ENCRYPT_CERT" ]; then
            echo "EncryptionScheme: X509"
            echo "EncryptionArgs:"
            echo "  public_key: |"
            sed 's/^/    /' "$ENCRYPT_CERT"
        else
            echo "EncryptionScheme: None"
        fi
        echo "OptVerbose: $([ "$VERBOSE" = true ] && echo Y || echo N)"
        echo "OptBanner: Y"
        echo "OptPrompt: N"
        echo "OptAdmin: Y"
        echo "OptFormat: jsonl"
        echo "OptFilenameTemplate: \"Collection-%Hostname%-%TIMESTAMP%\""
        echo "OptCollectorTemplate: \"${COLLECTOR_NAME}-$(echo "$os" | tr '[:upper:]' '[:lower:]')\""
        echo "OptProgressTimeout: 1800"
    } > "$spec"
}

build_collector() {
    local os="$1"
    local artifacts spec
    artifacts="$(artifacts_for "$os" "$COLLECTION_TYPE")"
    spec="$OUTPUT_DIR/${COLLECTOR_NAME}-$(echo "$os" | tr '[:upper:]' '[:lower:]')-spec.yaml"
    write_spec "$os" "$spec" "$artifacts"
    print_info "Building $os collector: $artifacts"
    # The collector is written into the datastore; use the output directory so nothing lands in $TMPDIR
    if "$VELOCIRAPTOR_BIN" collector --datastore "$OUTPUT_DIR" "$spec"; then
        print_success "Collector for $os built: $OUTPUT_DIR/${COLLECTOR_NAME}-$(echo "$os" | tr '[:upper:]' '[:lower:]')"
    else
        print_error "Failed to build the $os collector (spec kept at $spec)"
        return 1
    fi
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -t|--type)         COLLECTION_TYPE="${2:?}"; shift 2 ;;
        -p|--platform)     PLATFORM="${2:?}"; shift 2 ;;
        -a|--artifacts)    CUSTOM_ARTIFACTS="${2:?}"; shift 2 ;;
        -o|--output)       OUTPUT_DIR="${2:?}"; shift 2 ;;
        -n|--name)         COLLECTOR_NAME="${2:?}"; shift 2 ;;
        -e|--encrypt-cert) ENCRYPT_CERT="${2:?}"; shift 2 ;;
        -b|--binary)       VELOCIRAPTOR_BIN="${2:?}"; shift 2 ;;
        -v|--verbose)      VERBOSE=true; shift ;;
        -h|--help)         usage; exit 0 ;;
        *)                 print_error "Unknown option: $1"; usage >&2; exit 1 ;;
    esac
done

if [ "$COLLECTION_TYPE" = "custom" ] && [ -z "$CUSTOM_ARTIFACTS" ]; then
    print_error "--type custom requires --artifacts"
    exit 1
fi
if ! [[ "$COLLECTOR_NAME" =~ ^[A-Za-z0-9._-]+$ ]]; then
    print_error "Collector name may only contain letters, digits, '.', '_' and '-'"
    exit 1
fi
if [ -n "$ENCRYPT_CERT" ] && [ ! -f "$ENCRYPT_CERT" ]; then
    print_error "Certificate not found: $ENCRYPT_CERT"
    exit 1
fi
if ! command -v "$VELOCIRAPTOR_BIN" &>/dev/null; then
    print_error "Velociraptor binary not found: $VELOCIRAPTOR_BIN (set VELOCIRAPTOR_BIN or --binary)"
    exit 1
fi
VELOCIRAPTOR_BIN="$(command -v "$VELOCIRAPTOR_BIN")"
if [ -z "$ENCRYPT_CERT" ]; then
    print_warning "Collections will not be encrypted; use --encrypt-cert to protect evidence in transit"
fi

mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR="$(cd "$OUTPUT_DIR" && pwd)"
case "$PLATFORM" in
    windows) build_collector Windows ;;
    linux)   build_collector Linux ;;
    macos)   build_collector MacOS ;;
    all)     build_collector Windows; build_collector Linux; build_collector MacOS ;;
    *)       print_error "Unknown platform: $PLATFORM"; exit 1 ;;
esac

cat <<EOF

Next steps:
  1. Copy the collector to the target host over a trusted channel and record its hash.
  2. Run it with administrator/root privileges; it writes Collection-<host>-<time>.zip.
     macOS collectors are config packages (signed binaries cannot be repacked): run them with the
     official release binary: velociraptor-<version>-darwin-<arch> -- --embedded_config collector-macos
  3. Transfer the collection back, hash it, and record both hashes for chain of custody.
  4. Encrypted collections: velociraptor --config server.config.yaml unzip --dump_dir out file.zip
EOF
