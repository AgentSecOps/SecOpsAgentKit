# Enforcing Signatures at Kubernetes Admission

Load when images must be blocked from running unless they carry a valid cosign signature or
attestation from an expected identity.

## Kyverno (recommended)

[Kyverno](https://github.com/kyverno/kyverno) (Apache-2.0, ~8.4k stars) verifies cosign
signatures natively. Its policy library ships a maintained keyless example:
[`other-ivpol/verify-cosign-keyless/verify-cosign-keyless.yaml`](https://github.com/kyverno/policies/tree/main/other-ivpol/verify-cosign-keyless)
(`ImageValidatingPolicy`, Kyverno 1.20+). Its essential parts:

```yaml
apiVersion: policies.kyverno.io/v1
kind: ImageValidatingPolicy
metadata:
  name: verify-cosign-keyless
spec:
  validationActions: [Audit]        # start in Audit, then switch to [Deny]
  failurePolicy: Ignore              # use Fail once rollout is complete
  matchConstraints:
    resourceRules:
    - apiGroups: [""]
      apiVersions: ["v1"]
      operations: ["CREATE", "UPDATE"]
      resources: ["pods"]
  matchImageReferences:
  - glob: ghcr.io/my-org/*           # only images you sign
  validationConfigurations:
    mutateDigest: true                # rewrite tags to the verified digest
    required: true
  attestors:
  - name: ci
    cosign:
      keyless:
        identities:
        - issuer: https://token.actions.githubusercontent.com
          subject: https://github.com/my-org/my-app/.github/workflows/build-sign.yml@refs/heads/main
      ctlog:
        url: https://rekor.sigstore.dev
  variables:
  - name: allImages
    expression: >-
      images.?containers.orValue([]) + images.?initContainers.orValue([]) +
      images.?ephemeralContainers.orValue([])
  validations:
  - expression: >-
      variables.allImages.map(image, verifyImageSignatures(image, [attestors.ci])).all(count, count > 0)
```

Rollout:

1. Deploy in `Audit` with `failurePolicy: Ignore`; review policy reports for unsigned images
2. Sign every image in scope (including third-party images you mirror, or exclude them explicitly)
3. Switch to `validationActions: [Deny]` and `failurePolicy: Fail`
4. Keep `mutateDigest: true` so pods run exactly the digest that was verified

## Sigstore policy-controller

The Sigstore project's own admission controller
([sigstore/policy-controller](https://github.com/sigstore/policy-controller), ClusterImagePolicy
CRD) is an alternative. It has a smaller community (~180 stars) than Kyverno; prefer Kyverno
unless you need policy-controller-specific features. If used, install with
`webhook.failOpen=false` once all in-scope images are signed.

## Identity Hygiene

- Pin the exact workflow path and ref (`@refs/heads/main` or `@refs/tags/v*`), not just the
  organization: anyone can obtain a Fulcio certificate for a workflow in their own repository
- Never trust `--certificate-identity-regexp '.*'` or unanchored patterns
- For key-based signing, keep private keys in KMS (`awskms://`, `gcpkms://`, `azurekms://`,
  `hashivault://`) rather than files, and rotate when maintainers change
