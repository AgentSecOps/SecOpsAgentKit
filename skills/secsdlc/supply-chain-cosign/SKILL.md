---
name: supply-chain-cosign
description: >
  Software supply chain signing and verification with Sigstore cosign (v3): keyless signing of
  container images and blobs with OIDC identities, SBOM and provenance attestations, fail-closed
  verification by signer identity, and Kubernetes admission enforcement with Kyverno. Use when:
  (1) signing container images or release artifacts in CI, (2) attaching SBOM (SPDX/CycloneDX) or
  SLSA provenance attestations to images, (3) verifying that an image was built by a specific
  workflow before deploying it, (4) enforcing "signed images only" in Kubernetes, (5) meeting
  SLSA, SSDF (NIST SP 800-218) or EO 14028 artifact integrity requirements.
version: 0.1.1
maintainer: asrour
category: secsdlc
tags: [cosign, sigstore, signing, attestation, sbom, slsa, supply-chain, kyverno, container-security]
frameworks: [NIST, SOC2]
dependencies:
  tools: [cosign, python3]
references:
  - https://github.com/sigstore/cosign
  - https://docs.sigstore.dev/cosign/signing/overview/
  - https://slsa.dev/
---

# Supply Chain Signing with cosign

## Overview

[cosign](https://github.com/sigstore/cosign) (Apache-2.0, ~6.5k stars) signs and verifies OCI
artifacts. **Keyless** signing exchanges a CI or user OIDC token for a short-lived Fulcio
certificate and records the signature in the Rekor transparency log, so there are no long-lived
keys to protect. Verification then checks *who* signed (certificate identity and issuer), not only
*that* something was signed.

This skill targets cosign **v3.1.6** (2026-11). Notable v3 behaviour:

- Signatures are stored as Sigstore bundles; offline verification uses `--trusted-root`
- `cosign attach sbom` no longer exists: attach SBOMs as attestations with
  `cosign attest --type spdxjson|cyclonedx`
- `COSIGN_EXPERIMENTAL` is obsolete; keyless is the default

## Quick Start

```bash
# Install: verify the release checksum (never pipe an installer to a shell)
curl -sSfLO https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-amd64
curl -sSfLO https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign_checksums.txt
grep " cosign-linux-amd64$" cosign_checksums.txt | sha256sum -c -
sudo install -m 0755 cosign-linux-amd64 /usr/local/bin/cosign

# Verify an image signed by a specific GitHub Actions workflow (fail-closed wrapper)
scripts/verify_image.sh \
  --image ghcr.io/org/app@sha256:<digest> \
  --identity https://github.com/org/app/.github/workflows/build-sign.yml@refs/heads/main \
  --issuer https://token.actions.githubusercontent.com \
  --attestation-type spdxjson
```

## Core Workflows

### Workflow 1: Sign in CI (Keyless)

1. Grant the job `id-token: write`
2. Build and push the image; capture the **digest** (`steps.build.outputs.digest`)
3. `cosign sign --yes "$IMAGE@$DIGEST"`; never sign a tag, which can be moved afterwards
4. Generate an SBOM (`sbom-syft` skill) and attest it:
   `cosign attest --yes --type spdxjson --predicate sbom.spdx.json "$IMAGE@$DIGEST"`
5. Verify in the same job before publishing the digest

A complete SHA-pinned workflow is in `assets/github-actions-sign.yml`.

Keyless signatures embed the signer identity (a CI workflow URL, or a person's e-mail for
interactive signing) in a **public, permanent** transparency log. Use CI identities for releases;
use key-based or private-Sigstore signing if identities must not be published.

### Workflow 2: Verify Before Deploy

1. Decide the expected identity: exact workflow path **and** ref, plus issuer
2. Verify by digest: `scripts/verify_image.sh --image IMAGE@DIGEST --identity ... --issuer ...`
3. Require attestations you depend on (`--attestation-type spdxjson`, `slsaprovenance1`)
4. Deploy the digest the script prints, not the tag

Exit codes from `verify_image.sh`: 0 verified, 1 verification failed (no signature, identity
mismatch, missing attestation), 2 usage error.

```bash
# Equivalent raw cosign commands
cosign verify IMAGE@DIGEST \
  --certificate-identity "https://github.com/org/app/.github/workflows/build-sign.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
cosign verify-attestation --type spdxjson IMAGE@DIGEST \
  --certificate-identity "https://github.com/org/app/.github/workflows/build-sign.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### Workflow 3: Key-Based Signing (Air-Gapped or Private)

```bash
# Prefer a KMS key over a file key
cosign generate-key-pair --kms awskms:///alias/cosign-release
cosign sign --key awskms:///alias/cosign-release "$IMAGE@$DIGEST"
cosign verify --key cosign.pub "$IMAGE@$DIGEST"

# Offline verification with a saved image and the trusted root
cosign save "$IMAGE@$DIGEST" --dir ./image
cosign verify --key cosign.pub \
  --trusted-root ~/.sigstore/root/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json \
  --local-image ./image
```

### Workflow 4: Blobs and Release Artifacts

```bash
cosign sign-blob --yes --bundle artifact.sigstore.json ./dist/app.tar.gz
cosign verify-blob ./dist/app.tar.gz --bundle artifact.sigstore.json \
  --certificate-identity "https://github.com/org/app/.github/workflows/release.yml@refs/tags/v1.2.3" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Publish the `.sigstore.json` bundle next to each release asset so consumers can verify it.

### Workflow 5: Enforce in Kubernetes

Use Kyverno's `ImageValidatingPolicy` with a keyless attestor: start in Audit mode, sign every
in-scope image, then switch to Deny with `mutateDigest: true`. Full policy and rollout steps:
`references/admission_enforcement.md`.

## Attestation Types

| `--type` | Predicate | Typical producer |
|---|---|---|
| `spdxjson` / `spdx` | SPDX SBOM | Syft (`sbom-syft` skill) |
| `cyclonedx` | CycloneDX SBOM | Syft, Trivy |
| `slsaprovenance1` | SLSA provenance v1 | slsa-github-generator, BuildKit |
| `vuln` | Vulnerability scan result | Grype, Trivy |
| `openvex` | VEX statements | vexctl |
| `custom` | Any JSON predicate | your tooling |

## Security Considerations

- **Identity pinning**: always verify an exact identity (or a `^`-anchored regex scoped to one
  repository). Anyone can get a valid Fulcio certificate for their own repository, so issuer-only or
  `.*` checks prove nothing. `verify_image.sh` rejects unanchored regexes.
- **Digests, not tags**: sign, verify and deploy by digest; tags are mutable.
- **Sensitive data handling**: keyless signing publishes the signer identity permanently in Rekor;
  never sign with personal accounts for automated releases. Keep signing keys in KMS, never in the
  repository; CI tokens come from OIDC, not stored secrets.
- **Access control**: only release workflows on protected branches should have `id-token: write`;
  restrict who can modify those workflow files (CODEOWNERS, branch protection).
- **Audit logging**: Rekor entries are the audit trail; record the digest, identity and log index
  for each release.
- **Fail closed**: deployment must stop on any verification error, including network failures
  reaching the transparency log; don't add `--insecure-ignore-tlog` in production.
- **Compliance**: maps to SSDF PS.2 (verify integrity of released software), SLSA build integrity,
  EO 14028 Sec. 4(e), and SOC2 CC8.1 change management evidence.

## Bundled Resources

### Scripts (`scripts/`)

- `verify_image.sh` - Fail-closed signature (and optional attestation) verification by identity or
  key; prints the verified digest to deploy

### References (`references/`)

- `admission_enforcement.md` - Kyverno `ImageValidatingPolicy` for keyless signatures, rollout
  plan, policy-controller notes, identity hygiene

### Assets (`assets/`)

- `github-actions-sign.yml` - Build, keyless-sign, attest SPDX SBOM and verify, with SHA-pinned actions

## Integration Points

- **sbom-syft**: produce the SBOM predicate for `cosign attest`
- **container-grype / sca-trivy**: scan the signed digest; attest results with `--type vuln`
- **policy-opa**: gate deployments on verification output in CI
- **iac-checkov**: complements admission enforcement with manifest checks

## Troubleshooting

- `no signatures found`: the image (by that digest) was never signed, or signatures live in another
  repository (check `COSIGN_REPOSITORY`)
- `none of the expected identities matched`: compare the subject in the error with your expected
  workflow path and ref (tags vs branches produce different identities)
- `no matching attestations`: the attestation type differs (`spdx` vs `spdxjson`) or it was signed by
  another identity

## References

- [cosign](https://github.com/sigstore/cosign) and [Sigstore documentation](https://docs.sigstore.dev/)
- [SLSA](https://slsa.dev/)
- [NIST SP 800-218 (SSDF)](https://csrc.nist.gov/publications/detail/sp/800-218/final)
- [Kyverno image verification](https://kyverno.io/docs/)
