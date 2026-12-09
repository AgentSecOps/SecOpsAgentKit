#!/usr/bin/env bash
#
# Verify a container image signature (and optionally an attestation) with cosign.
# Fails closed: any missing signature, identity mismatch or tool error exits non-zero.
#
# Usage:
#   verify_image.sh --image IMAGE --identity ID --issuer URL [--attestation-type TYPE]
#   verify_image.sh --image IMAGE --identity-regexp REGEX --issuer URL
#   verify_image.sh --image IMAGE --key cosign.pub [--attestation-type TYPE]
#
# Exit codes: 0 verified, 1 verification failed, 2 usage error

set -euo pipefail

IMAGE=""
IDENTITY=""
IDENTITY_REGEXP=""
ISSUER=""
KEY=""
ATTESTATION_TYPE=""

usage() {
    sed -n '3,12p' "$0" | sed 's/^# \{0,1\}//'
    cat <<EOF

Options:
  --image IMAGE              Image reference; a digest (@sha256:...) is strongly preferred
  --identity ID              Exact signer identity (e.g. GitHub workflow URL with ref)
  --identity-regexp REGEX    Signer identity regex (anchor it: ^https://github.com/org/repo/...)
  --issuer URL               OIDC issuer (GitHub Actions: https://token.actions.githubusercontent.com)
  --key FILE|KMS-URI         Verify against a public key instead of a keyless identity
  --attestation-type TYPE    Also require an attestation: spdxjson, cyclonedx, slsaprovenance1, vuln, openvex, ...
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --image)            IMAGE="${2:?}"; shift 2 ;;
        --identity)         IDENTITY="${2:?}"; shift 2 ;;
        --identity-regexp)  IDENTITY_REGEXP="${2:?}"; shift 2 ;;
        --issuer)           ISSUER="${2:?}"; shift 2 ;;
        --key)              KEY="${2:?}"; shift 2 ;;
        --attestation-type) ATTESTATION_TYPE="${2:?}"; shift 2 ;;
        -h|--help)          usage; exit 0 ;;
        *)                  echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ -z "$IMAGE" ]]; then
    echo "Error: --image is required" >&2; exit 2
fi
if [[ -z "$KEY" ]]; then
    if [[ -z "$ISSUER" || ( -z "$IDENTITY" && -z "$IDENTITY_REGEXP" ) ]]; then
        echo "Error: keyless verification needs --issuer and --identity (or --identity-regexp); or use --key" >&2
        exit 2
    fi
    if [[ -n "$IDENTITY_REGEXP" && "$IDENTITY_REGEXP" != ^* ]]; then
        echo "Error: anchor --identity-regexp with ^ so other repositories cannot match it" >&2
        exit 2
    fi
fi
if ! command -v cosign &>/dev/null; then
    echo "Error: cosign is not installed (verify the release checksum when installing)" >&2
    exit 2
fi
if [[ "$IMAGE" != *@sha256:* ]]; then
    echo "Warning: $IMAGE is not pinned by digest; a tag can be moved after verification" >&2
fi

TRUST_ARGS=()
if [[ -n "$KEY" ]]; then
    TRUST_ARGS=(--key "$KEY")
else
    TRUST_ARGS=(--certificate-oidc-issuer "$ISSUER")
    if [[ -n "$IDENTITY" ]]; then
        TRUST_ARGS+=(--certificate-identity "$IDENTITY")
    else
        TRUST_ARGS+=(--certificate-identity-regexp "$IDENTITY_REGEXP")
    fi
fi

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "Verifying signature: $IMAGE" >&2
if ! cosign verify "${TRUST_ARGS[@]}" --output json "$IMAGE" > "$WORK/sig.json" 2> "$WORK/sig.err"; then
    echo "FAIL: signature verification failed" >&2
    tail -3 "$WORK/sig.err" >&2
    exit 1
fi
DIGEST=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d[0]["critical"]["image"]["docker-manifest-digest"])' "$WORK/sig.json")
echo "OK: signature verified for digest $DIGEST" >&2

if [[ -n "$ATTESTATION_TYPE" ]]; then
    echo "Verifying $ATTESTATION_TYPE attestation" >&2
    if ! cosign verify-attestation "${TRUST_ARGS[@]}" --type "$ATTESTATION_TYPE" "$IMAGE" > "$WORK/att.json" 2> "$WORK/att.err"; then
        echo "FAIL: no valid $ATTESTATION_TYPE attestation from the expected signer" >&2
        tail -3 "$WORK/att.err" >&2
        exit 1
    fi
    echo "OK: $ATTESTATION_TYPE attestation verified" >&2
fi

# Deploy by this digest, not by the tag that was verified
echo "${IMAGE%@*}@${DIGEST}"
