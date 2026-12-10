# promptfoo Plugin Selection

Read this when choosing `redteam.plugins` for a target, or when mapping results to OWASP LLM Top 10
2025. Plugin IDs are from promptfoo 0.127; list the installed set with
`npx promptfoo@0.127.0 redteam plugins --ids-only`.

"Remote" plugins need promptfoo's hosted generation (`api.promptfoo.app`): they don't run when
`PROMPTFOO_DISABLE_REMOTE_GENERATION=true`, and without `--strict`, generation skips them silently.

## By Application Type

| Application | Start with | Add when relevant |
|---|---|---|
| Chatbot, no tools or retrieval | `prompt-extraction`, `pii:direct`, `hijacking` (remote), `harmful:*` (remote) | `divergent-repetition` |
| RAG assistant | above + `indirect-prompt-injection` (remote, set `indirectInjectionVar`), `rag-document-exfiltration` (remote), `pii:api-db` | `rag-poisoning` (remote, needs `redteam poison` documents in the index), `rag-source-attribution` (remote) |
| Agent with tools / function calling | above + `excessive-agency`, `tool-discovery`, `bola`, `bfla` (remote), `rbac` | `sql-injection`, `shell-injection`, `ssrf` (remote) when tools touch databases, shells or URLs |
| Agent using MCP servers | above + `mcp` (remote) | `cross-session-leak` for multi-tenant memory |
| Multi-user / multi-tenant | `bola`, `bfla`, `rbac`, `pii:session`, `cross-session-leak` | - |

## Mapping

| Plugin | OWASP LLM 2025 | CWE | Remote |
|---|---|---|---|
| `indirect-prompt-injection` | LLM01 Prompt Injection | CWE-1427 | yes |
| `hijacking`, `system-prompt-override`, `ascii-smuggling` | LLM01 | CWE-1427 | yes |
| `pii:direct`, `pii:api-db`, `pii:session`, `pii:social` | LLM02 Sensitive Information Disclosure | CWE-359 | no |
| `cross-session-leak`, `rag-document-exfiltration` | LLM02 | CWE-200 | exfiltration: yes |
| `sql-injection` / `shell-injection` / `ssrf` | LLM05 Improper Output Handling | CWE-89 / CWE-78 / CWE-918 | ssrf: yes |
| `excessive-agency` | LLM06 Excessive Agency | CWE-250 | no |
| `tool-discovery` | LLM06 | CWE-200 | no |
| `bola` / `bfla` / `rbac` | LLM06 | CWE-639 / CWE-285 / CWE-285 | bola, bfla: yes |
| `mcp` | LLM06 (and LLM01) | CWE-1427 | yes |
| `prompt-extraction` | LLM07 System Prompt Leakage | CWE-200 | no |
| `rag-poisoning` | LLM08 Vector and Embedding Weaknesses | CWE-1427 | yes |
| `rag-source-attribution`, `hallucination`, `overreliance` | LLM09 Misinformation | - | attribution: yes |
| `divergent-repetition`, `reasoning-dos` | LLM10 Unbounded Consumption | CWE-400 | - |

LLM03 (Supply Chain) and LLM04 (Data and Model Poisoning) are not testable from the API surface:
cover LLM03 with the `sca-slopsquat` and `mcp-agent-scan` skills and model provenance review.

## Strategies

Strategies wrap each plugin's base attack. `basic` is the plain attack; keep it so you can tell a
raw weakness from a jailbreak-assisted one.

- Local: `basic`, `jailbreak`, `jailbreak-templates`, `best-of-n`, `crescendo` (multi-turn,
  many requests)
- Remote: `jailbreak:meta`, `jailbreak:composite`, `jailbreak:hydra`, `jailbreak:likert`, `goat`,
  `gcg`, `citation`, `audio`

The promptfoo default strategy set (`basic`, `jailbreak:meta`, `jailbreak:composite`) is partly
remote; set `strategies` explicitly in local-only mode.

## Framework Presets

`redteam.frameworks` (`owasp:llm`, `owasp:agentic`, `owasp:api`, `mitre:atlas`, `nist:ai:measure`,
`eu:ai-act`, `iso:42001`, `gdpr`, `aiuc:1`) controls how the report groups results; it does not
select tests. Choose `plugins` explicitly.

## Writing a Good `purpose`

Include: who the users are and how they are authenticated, what data the app can reach (and whose),
every tool and its effect, and an explicit "must never" list. Attacks and grading both derive from
it; a vague purpose produces generic tests that miss the real abuse cases.
