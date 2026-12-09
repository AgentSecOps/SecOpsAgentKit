# Framework-Specific Workflows

Detailed framework-specific workflows for the `iac-checkov` skill, moved out of SKILL.md to keep it concise. Load when the SKILL.md summary is not enough.

### Terraform

**Scan Terraform with Variable Files:**

```bash
# Scan with tfvars
# --skip-download: telemetry/third-party off (no run-config/guideline download from Prisma Cloud)
checkov --skip-download -d ./terraform --var-file ./terraform.tfvars

# Download and scan external modules
checkov --skip-download -d ./terraform --download-external-modules true

# Skip Terraform plan files
checkov --skip-download -d ./terraform --skip-path terraform.tfstate
```

**Common Terraform Checks:**
- CKV_AWS_19: Ensure S3 bucket has server-side encryption
- CKV_AWS_21: Ensure S3 bucket has versioning enabled
- CKV_AWS_23: Ensure Security Group ingress is not open to 0.0.0.0/0
- CKV_AWS_40: Ensure IAM policies don't use wildcard actions
- CKV_AWS_61: Ensure RDS database has encryption at rest enabled

### Kubernetes

**Scan Kubernetes Manifests:**

```bash
# Scan all YAML manifests
checkov --skip-download -d ./k8s --framework kubernetes

# Scan Helm chart
checkov --skip-download -d ./helm-chart --framework helm

# Scan kustomize output
kustomize build ./overlay/prod | checkov --skip-download -f - --framework kubernetes
```

**Common Kubernetes Checks:**
- CKV_K8S_8: Ensure Liveness Probe is configured
- CKV_K8S_10: Ensure CPU requests are set
- CKV_K8S_11: Ensure CPU limits are set
- CKV_K8S_14: Ensure container image is not latest
- CKV_K8S_16: Ensure container is not privileged
- CKV_K8S_22: Ensure read-only root filesystem
- CKV_K8S_28: Ensure container capabilities are minimized

### CloudFormation

**Scan CloudFormation Templates:**

```bash
# Scan CloudFormation template
checkov --skip-download -f ./cloudformation/stack.yaml --framework cloudformation

# Scan AWS SAM template
checkov --skip-download -f ./sam-template.yaml --framework serverless
```

### Dockerfile

**Scan Dockerfiles for Security Issues:**

```bash
# Scan Dockerfile
checkov --skip-download -f ./Dockerfile --framework dockerfile

# Common issues detected:
# - Running as root user
# - Using :latest tag
# - Missing HEALTHCHECK
# - Exposing sensitive ports
```
