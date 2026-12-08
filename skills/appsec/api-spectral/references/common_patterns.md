# Common Patterns

Detailed common patterns for the `api-spectral` skill, moved out of SKILL.md to keep it concise. Load when the SKILL.md summary is not enough.

### Pattern 1: Security-First API Design Validation

Validate API specifications during design phase:

```bash
# Design phase validation (strict security rules)
spectral lint api-design.yaml \
  --ruleset .spectral-owasp.yaml \
  --fail-severity warn \
  --verbose
```

### Pattern 2: API Specification Diff Analysis

Detect security regressions between API versions:

```bash
# Compare two API specification versions
spectral lint api-v2.yaml --ruleset .spectral.yaml -o v2-findings.json
spectral lint api-v1.yaml --ruleset .spectral.yaml -o v1-findings.json

# Findings present in the new results but not the old ones (by rule, path and file)
jq -n --slurpfile old v1-findings.json --slurpfile new v2-findings.json \
  '[$new[0][] | {code, path: (.path|join(".")), source}] - [$old[0][] | {code, path: (.path|join(".")), source}]'
```

### Pattern 3: Multi-Environment API Security

Different rulesets for development, staging, production:

```yaml
# .spectral-dev.yaml (permissive)
extends: ["spectral:oas"]
rules:
  servers-use-https: warn

# .spectral-prod.yaml (strict)
extends: ["spectral:oas"]
rules:
  servers-use-https: error
  operation-security-defined: error
```
