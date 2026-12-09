# Troubleshooting

Detailed troubleshooting for the `iac-checkov` skill, moved out of SKILL.md to keep it concise. Load when the SKILL.md summary is not enough.

### Issue: Too Many Findings Overwhelming Team

**Solution**: Use progressive adoption with baselines:

```bash
# Create baseline with current state
# --skip-download: telemetry/third-party off (no run-config/guideline download from Prisma Cloud)
checkov --skip-download -d ./terraform --create-baseline

# Only fail on new issues
checkov --skip-download -d ./terraform --baseline .checkov.baseline --soft-fail-on LOW,MEDIUM
```

### Issue: False Positives for Legitimate Use Cases

**Solution**: Use inline suppressions with justification:

```hcl
# Provide clear business justification
resource "aws_security_group" "allow_office" {
  # checkov:skip=CKV_AWS_23:Office IP range needs SSH access for developers
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["203.0.113.0/24"]  # Office IP range
  }
}
```

### Issue: Scan Takes Too Long

**Solution**: Optimize scan scope:

```bash
# Skip unnecessary paths
checkov --skip-download -d ./terraform \
  --skip-path .terraform/ \
  --skip-path modules/vendor/ \
  --skip-framework secrets

# Use compact output
checkov --skip-download -d ./terraform --compact --quiet
```

### Issue: Custom Policies Not Loading

**Solution**: Verify policy structure and loading:

```bash
# Check policy syntax
python3 custom_checks/my_policy.py

# Ensure proper directory structure
checkov --skip-download -d ./terraform \
  --external-checks-dir ./custom_checks \
  --list

# Debug with verbose output
checkov --skip-download -d ./terraform --external-checks-dir ./custom_checks -v
```

### Issue: Integration with Private Terraform Modules

**Solution**: Configure module access:

```bash
# Set up Terraform credentials
export TF_TOKEN_app_terraform_io="your-token"

# Download external modules
checkov --skip-download -d ./terraform --download-external-modules true

# Or scan after terraform init
cd ./terraform && terraform init
checkov --skip-download -d .
```
