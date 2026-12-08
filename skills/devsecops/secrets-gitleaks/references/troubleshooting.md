# Troubleshooting

Detailed troubleshooting for the `secrets-gitleaks` skill, moved out of SKILL.md to keep it concise. Load when the SKILL.md summary is not enough.

### Issue: Too Many False Positives

**Symptoms**: Legitimate code patterns flagged as secrets (test fixtures, examples, placeholders)

**Solution**:
1. Review findings to identify patterns: `grep -i "example\|test\|placeholder" gitleaks-report.json`
2. Add to allowlist in `.gitleaks.toml`:
   ```toml
   [allowlist]
   paths = ['''test/''', '''examples/''', '''\.md$''']
   stopwords = ["EXAMPLE", "PLACEHOLDER", "YOUR_API_KEY_HERE"]
   ```
3. Use commit allowlists for specific false positives:
   ```toml
   [allowlist]
   commits = ["commit-sha-here"]
   ```
4. Consult `references/false_positives.md` for common patterns

### Issue: Performance Issues on Large Repositories

**Symptoms**: Scans taking excessive time (>10 minutes), high memory usage

**Solution**:
1. Use `--log-opts` to limit git history: `gitleaks git --redact --log-opts="--since=2024-01-01"`
2. Scan specific branches: `gitleaks git --redact --log-opts="origin/main"`
3. Use baseline approach to scan only recent changes
4. Consider shallow clone for initial scans: `git clone --depth=1000`
5. Parallelize scans across multiple branches or subdirectories

### Issue: Pre-commit Hook Blocking Valid Commits

**Symptoms**: Developers unable to commit code with legitimate patterns

**Solution**:
1. Add inline comment to bypass hook: `# gitleaks:allow`
2. Update `.gitleaks.toml` allowlist for the specific pattern
3. Use `--redact` to safely review findings: `gitleaks git --pre-commit --staged --redact`
4. Temporary bypass (use with caution): `git commit --no-verify`
5. Review with security team if pattern is genuinely needed

### Issue: Secrets Found in Git History

**Symptoms**: Secrets detected in old commits, already removed from current code

**Solution**:
1. Rotate compromised credentials immediately (highest priority)
2. For public repositories, consider full history rewrite using:
   - `git filter-repo` (recommended): `git filter-repo --path-glob '*.env' --invert-paths`
   - BFG Repo-Cleaner: `bfg --delete-files credentials.json`
3. Force-push cleaned history: `git push --force`
4. Notify all contributors to rebase/re-clone
5. See `references/remediation_guide.md` for detailed procedures
6. Document incident in security audit log

### Issue: Custom Secret Patterns Not Detected

**Symptoms**: Organization-specific secrets not caught by default rules

**Solution**:
1. Develop regex pattern: Test at regex101.com with sample secrets
2. Add custom rule to `.gitleaks.toml`:
   ```toml
   [[rules]]
   id = "custom-secret-id"
   description = "Description"
   regex = '''your-pattern-here'''
   secretGroup = 1  # Capture group containing actual secret
   ```
3. Test pattern: `gitleaks dir . --config .gitleaks.toml -v`
4. Consider entropy threshold if pattern is ambiguous:
   ```toml
   [[rules.Entropies]]
   Min = "3.5"
   Max = "7.0"
   Group = "1"
   ```
5. Validate with known true positives and negatives
