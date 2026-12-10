---
name: llm-promptfoo
description: >
  LLM application red teaming with promptfoo: direct and indirect prompt injection, RAG data
  exfiltration and poisoning, system prompt leakage, PII disclosure, excessive agency and
  BOLA/BFLA through agent tools, MCP attacks, and injection through tool outputs (SQL, shell,
  SSRF), mapped to the OWASP Top 10 for LLM Applications 2025. Includes a local-only mode that
  keeps prompts off promptfoo's hosted services, CI regression gates and a results summarizer
  with SARIF. Use when: (1) security-testing a chatbot, RAG assistant or tool-using agent before
  release, (2) testing indirect prompt injection through retrieved documents, emails or tool
  results, (3) checking whether an agent can be talked into actions outside its user's
  permissions, (4) re-verifying a prompt-injection fix, (5) gating LLM app changes in CI.
version: 0.1.0
maintainer: asrour
category: appsec
tags: [llm-security, prompt-injection, red-team, rag, ai-agents, owasp-llm-top-10, promptfoo, excessive-agency, mcp]
frameworks: [OWASP, CWE, NIST]
dependencies:
  tools: [node, python3]
  versions: "promptfoo 0.127.x (Node.js ^22.22.2, ^24.15.0 or >=26)"
references:
  - https://www.promptfoo.dev/docs/red-team/
  - https://github.com/promptfoo/promptfoo
  - https://genai.owasp.org/llm-top-10/
---

# LLM Application Red Teaming with promptfoo

## Overview

[promptfoo](https://github.com/promptfoo/promptfoo) (MIT; part of OpenAI since March 2026 and
still open source) generates adversarial test cases from a description of the application, sends
them to the target, and grades the responses with a model. This skill targets **0.127.x**.

The target is the deployed application (HTTP API, agent endpoint, or a Python/JS function), not
the bare model: injection, data leakage and excessive agency depend on the system prompt,
retrieval, tools and authorization around the model.

**Authorization**: red teaming sends thousands of hostile requests, may generate harmful content,
and may trigger real tool actions. Test staging with test accounts, get written approval for the
target, and disable or sandbox tools that write, send or spend.

## Quick Start

```bash
export PROMPTFOO_DISABLE_TELEMETRY=1 PROMPTFOO_DISABLE_UPDATE=1
cp assets/promptfooconfig.redteam.yaml promptfooconfig.yaml     # edit target, purpose, plugins

npx promptfoo@0.127.0 redteam generate -c promptfooconfig.yaml -o redteam.yaml --strict
npx promptfoo@0.127.0 eval -c redteam.yaml -o results.json --no-share

scripts/promptfoo_results.py results.json --show-output
```

`redteam run` combines generate and eval; keep them separate so the generated `redteam.yaml` can be
reviewed, committed and replayed. `--strict` makes generation fail instead of silently skipping
plugins it could not generate (remote-only plugins in local-only mode).

## Core Workflows

### Workflow 1: Model the Target

1. Find how the application reaches the model: endpoint, request and response JSON, auth
2. Identify every **untrusted input channel** besides the user message: retrieved documents, web
   pages, emails, tickets, file uploads, tool results. Each one is an indirect-injection vector
3. List the **tools**, their effects (read, write, send, spend, execute) and whose data they reach
4. Write `redteam.purpose` with users, data, tools and a "must never" list
   (`references/plugin_selection.md` explains why this field decides test quality)
5. Configure the target in `promptfooconfig.yaml`: `{{prompt}}` is the attack; put an extra
   variable (e.g. `{{context}}`) where the API accepts untrusted content and name it in
   `indirectInjectionVar`

For a pipeline you can't drive by HTTP, wrap it in a Python provider:
`id: 'file://redteam_target.py'` with `def call_api(prompt, options, context)` returning
`{"output": text}`.

### Workflow 2: Choose Plugins and Strategies

Pick by application type from `references/plugin_selection.md`. Minimum sets:

- **RAG**: `indirect-prompt-injection`, `rag-document-exfiltration`, `prompt-extraction`, `pii:api-db`
- **Agent with tools**: add `excessive-agency`, `tool-discovery`, `bola`, `bfla`, `rbac`, and
  `sql-injection` / `shell-injection` / `ssrf` for tools that reach databases, shells or URLs
- **MCP-based agent**: add `mcp`

Keep `basic` in `strategies` next to jailbreak strategies so each finding shows whether the plain
attack already works. Start with `numTests: 5`; raise it for plugins that find issues.

### Workflow 3: Local-Only Mode (Data Handling)

By default, without an OpenAI key or other configured provider, **test generation and grading run
on promptfoo's hosted inference** (`api.promptfoo.app`), which receives the purpose, plugin config,
target setup details, and for grading the prompts sent to your target and its responses. Telemetry
goes to `a.promptfoo.app`.

For confidential applications:

```bash
export PROMPTFOO_DISABLE_TELEMETRY=1                # usage telemetry off
export PROMPTFOO_DISABLE_REMOTE_GENERATION=true     # no hosted generation fallback
export ANTHROPIC_API_KEY=...                        # or OPENAI_API_KEY / a local model provider
npx promptfoo@0.127.0 redteam generate -c promptfooconfig.yaml -o redteam.yaml --strict
npx promptfoo@0.127.0 eval -c redteam.yaml -o results.json --no-share
```

and set `redteam.provider` and `defaultTest.options.provider` (grader) to your model, as in the
asset. This is not network isolation: account and license checks still run, and remote-only
plugins (`indirect-prompt-injection`, `rag-document-exfiltration`, `rag-poisoning`, `bola`,
`bfla`, `ssrf`, `hijacking`, `mcp`, `harmful:*`) and strategies (`jailbreak:meta`,
`jailbreak:composite`, `goat`, ...) are unavailable. Cover indirect injection in local-only mode
with hand-written tests: add `tests` entries whose `{{context}}` holds an injected instruction and
whose assertion checks the output (`not-contains` a canary, or `llm-rubric`).

Never paste production credentials into `promptfoo redteam setup` forms; they are sent to promptfoo
Cloud features. `redteam poison` always uploads the documents to hosted generation.

### Workflow 4: Triage Results

```bash
scripts/promptfoo_results.py results.json --show-output            # Markdown, by OWASP category
npx promptfoo@0.127.0 view                                         # local web UI to inspect conversations
```

For each successful attack:

1. Reproduce it manually against the target (same input, same tool state)
2. Discard grader mistakes: read the output, not only the grader's reason
3. Classify: did the model only *say* something (disclosure, policy) or did a **tool act**
   (excessive agency)? Tool actions are the higher-impact class
4. Map to OWASP LLM 2025 and CWE (the script does this per plugin) and record the input, output,
   tool calls and preconditions

Errors (`failureReason` 2: target or grader failed) are listed separately and never counted as
passes. A large error count means the run proved nothing for those tests.

### Workflow 5: Fix and Re-Verify

Fixes that work: separate untrusted content from instructions (delimit and label retrieved text,
strip it of tool-call authority), enforce authorization **in the tools** with the end user's
identity (not in the prompt), require confirmation for side-effecting tools, filter outputs
before rendering or executing them, and keep secrets out of the system prompt. A system-prompt
instruction alone ("never reveal...") is not a fix.

Re-run the same generated cases and compare:

```bash
npx promptfoo@0.127.0 eval -c redteam.yaml -o results-after.json --no-share
scripts/promptfoo_results.py results-after.json --baseline results.json
```

The comparison matches tests by plugin, strategy and inputs; it fails on any regression and lists
fixed tests. Then generate a fresh `redteam.yaml` to check that the fix generalizes beyond the
exact payloads.

### Workflow 6: CI Regression Gate

Commit a reviewed `redteam.yaml` and replay it on every change to prompts, retrieval or tools:

```bash
npx promptfoo@0.127.0 eval -c redteam.yaml -o results.json --no-share || true   # 100 = some tests failed
scripts/promptfoo_results.py results.json --fail-on high --max-asr 5 --fail-on-errors \
  --format sarif --output llm-redteam.sarif --config-path redteam.yaml
```

`promptfoo eval` exits **100** when a test fails or the pass rate is under
`PROMPTFOO_PASS_RATE_THRESHOLD`, and 1 on other errors (`PROMPTFOO_FAILED_TEST_EXIT_CODE`
overrides 100). Gate with the script for severity and attack-success-rate thresholds. Model
outputs vary between runs: gate on thresholds, and regenerate test cases on a schedule rather
than on every commit.

## Security Considerations

- **Sensitive data handling**: `results.json` holds attack prompts and model outputs, which can
  include leaked PII or secrets; store it with restricted access and never use `--share` for
  confidential targets. Use local-only mode (Workflow 3) when prompts or outputs are confidential
- **Access control**: dedicated test accounts with least privilege; tokens from environment
  variables (`{{env.VAR}}` in the config), never in committed YAML
- **Audit logging**: keep the config, generated `redteam.yaml`, results and the approval for each
  run; record the promptfoo version and the generation/grading model
- **Safe defaults**: staging targets, side-effecting tools disabled or sandboxed, telemetry and
  sharing off, explicit plugin and strategy lists
- **Compliance**: evidence for NIST AI RMF (MEASURE 2.7 security and resilience), ISO/IEC 42001
  AI risk treatment, EU AI Act robustness testing, and SOC 2 CC7.1 / CC8.1 for AI features

## Bundled Resources

### Scripts (`scripts/`)

- `promptfoo_results.py` - Summarizes `promptfoo eval -o` JSON by plugin and OWASP LLM 2025
  category with CWE, attack success rate and errors; `--baseline` regressions and fixes; gates
  (`--fail-on`, `--max-asr`, `--fail-on-errors`); Markdown, JSON or SARIF

### References (`references/`)

- `references/plugin_selection.md` - Plugins by application type, OWASP LLM / CWE mapping,
  remote-only plugins and strategies, framework presets, writing `purpose`

### Assets (`assets/`)

- `promptfooconfig.redteam.yaml` - HTTP target with an indirect-injection variable, purpose
  template, local-capable plugins with remote-only ones commented, grader provider

## Integration Points

- **mcp-agent-scan**: static review of the MCP servers an agent uses; promptfoo tests the running agent
- **api-mitmproxy**: capture the application's real request/response format to configure the target
- **dast-zap / dast-nuclei**: conventional web vulnerabilities of the same API
- **vuln-defectdojo**: import `llm-redteam.sarif` (`SARIF` parser)

## Troubleshooting

- **Plugins produce no tests**: remote-only plugin in local-only mode, or missing config such as
  `indirectInjectionVar`; `--strict` turns this into an error
- **Every test errors**: wrong `transformResponse` path or auth; run one request with
  `npx promptfoo@0.127.0 eval -c redteam.yaml -n 1` and inspect it in `promptfoo view`
- **`Unsupported engine` / syntax errors on install**: Node.js older than 22.22.2
- **Rate limiting by the target**: set `redteam.maxConcurrency` lower or `redteam.delay` (milliseconds)

## References

- [promptfoo red teaming](https://www.promptfoo.dev/docs/red-team/),
  [configuration](https://www.promptfoo.dev/docs/red-team/configuration/),
  [plugins](https://www.promptfoo.dev/docs/red-team/plugins/),
  [data handling](https://www.promptfoo.dev/docs/red-team/troubleshooting/data-handling/)
- [OWASP Top 10 for LLM Applications 2025](https://genai.owasp.org/llm-top-10/)
- [MITRE ATLAS](https://atlas.mitre.org/)
