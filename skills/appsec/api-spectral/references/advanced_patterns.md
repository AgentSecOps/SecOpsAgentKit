# Advanced Patterns

Detailed advanced patterns for the `api-spectral` skill, moved out of SKILL.md to keep it concise. Load when the SKILL.md summary is not enough.

### Pattern 1: Multi-Specification Governance

Enforce consistent security standards across API portfolio:

```bash
# Scan all API specifications with organization ruleset
find api-specs/ -name "*.yaml" -o -name "*.json" | while read spec; do
  echo "Linting: $spec"
  spectral lint "$spec" \
    --ruleset .spectral-org-standards.yaml \
    --format json \
    --output "reports/$(basename $spec .yaml)-report.json"
done

# Aggregate findings across the portfolio into one HTML report
jq -s 'add' reports/*-report.json > portfolio.json
python3 scripts/parse_spectral_results.py --input portfolio.json \
  --output portfolio-security-report.html --format html --map-owasp
```

### Pattern 2: Progressive Severity Enforcement

Start with warnings and progressively enforce stricter rules:

```yaml
# .spectral-phase1.yaml - Initial rollout (warnings only)
extends: ["spectral:oas"]
rules:
  servers-use-https: warn
  operation-security-defined: warn

# .spectral-phase2.yaml - Enforcement phase (errors)
extends: ["spectral:oas"]
rules:
  servers-use-https: error
  operation-security-defined: error
```

```bash
# Phase 1: Awareness (don't fail builds)
spectral lint openapi.yaml --ruleset .spectral-phase1.yaml

# Phase 2: Enforcement (fail on violations)
spectral lint openapi.yaml --ruleset .spectral-phase2.yaml --fail-severity error
```

### Pattern 3: API Security Pre-Commit Validation

Prevent insecure API specifications from being committed:

```bash
# .git/hooks/pre-commit
#!/bin/bash

# Find staged API specification files
SPECS=$(git diff --cached --name-only --diff-filter=ACM | grep -E '\.(yaml|yml|json)$' | grep -E '(openapi|swagger|api)')

if [ -n "$SPECS" ]; then
  echo "Validating API specifications..."
  for spec in $SPECS; do
    spectral lint "$spec" --ruleset .spectral.yaml --fail-severity error
    if [ $? -ne 0 ]; then
      echo "Security validation failed for $spec"
      exit 1
    fi
  done
fi
```

### Pattern 4: Automated Security Review Comments

Generate security review comments for pull requests:

```bash
# In GitHub Actions, Spectral's github-actions format becomes inline PR annotations
spectral lint openapi.yaml --ruleset .spectral.yaml --format github-actions

# Elsewhere, feed SARIF to reviewdog (see the reviewdog skill)
spectral lint openapi.yaml --ruleset .spectral.yaml --format sarif | \
  reviewdog -f=sarif -name=Spectral -reporter=github-pr-review
```
