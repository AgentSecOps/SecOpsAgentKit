# Troubleshooting

Detailed troubleshooting for the `pytm` skill, moved out of SKILL.md to keep it concise. Load when the SKILL.md summary is not enough.

### Issue: Missing Threats in Output

**Symptoms**: Expected STRIDE threats not appearing in generated report

**Solution**:
1. Verify component properties are set correctly (e.g., `isSQL=True` for databases)
2. Check data flow security attributes (`isEncrypted`, `protocol`)
3. Ensure components are assigned to boundaries
4. Review trust boundary crossings
5. Inspect threat conditions with `python3 threat_model.py --describe <Element>` and pytm's `threatlib/threats.json`

### Issue: Diagram Generation Failure

**Symptoms**: DFD not generated or graphviz errors

**Solution**:
```bash
# Verify graphviz installation
dot -V

# Install graphviz if missing
brew install graphviz  # macOS
sudo apt-get install graphviz  # Linux

# Test pytm with simple model
python -c "from pytm import TM; tm = TM('test'); tm.process()"
```

### Issue: Too Many False Positive Threats

**Symptoms**: Identified threats don't apply to your architecture

**Solution**:
1. Set accurate component properties to suppress irrelevant threats
2. Use threat conditions to filter: `threat.condition = "..."`
3. Document why threats don't apply: `threat.mitigation = "N/A - using managed service"`
4. Keep organisation-specific threats in a custom threat library JSON loaded via `tm.threatsFile`

### Issue: Threat Model Maintenance Drift

**Symptoms**: Threat model doesn't reflect current architecture

**Solution**:
1. Store threat models in version control alongside architecture diagrams
2. Trigger threat model regeneration in CI on architecture changes
3. Schedule quarterly threat model reviews
4. Link threat model updates to architecture review board approvals
5. Gate CI on `--json` findings (see Workflow 4) to keep the model complete
