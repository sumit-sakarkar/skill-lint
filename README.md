<p align="center">
  <img src="assets/banner.svg" alt="skill-lint: security scanner and linter for Claude Agent Skills (SKILL.md)" width="100%">
</p>

<h1 align="center">skill-lint: Security Scanner, Risk Score &amp; Linter for Claude Agent Skills</h1>

<p align="center">
  <b>Scan any Claude Code skill (<code>SKILL.md</code>) for prompt injection, hidden Unicode, credential theft, data exfiltration, remote code execution, remote-instruction loading and broken frontmatter <i>before</i> you install it. Get a 0-100 risk score and a list of what each skill can do (shell, network, credentials), and automatically block unsafe skills with Claude Code hooks.</b>
</p>

<p align="center">
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-22c55e"></a>
  <img alt="Python 3.8+" src="https://img.shields.io/badge/python-3.8%2B-3776ab">
  <img alt="Zero dependencies" src="https://img.shields.io/badge/dependencies-0-f97316">
  <img alt="Works with Claude Code" src="https://img.shields.io/badge/Claude%20Code-skills%20%26%20plugins-d97757">
  <img alt="40+ rules" src="https://img.shields.io/badge/rules-40%2B-a78bfa">
  <img alt="Risk score 0-100" src="https://img.shields.io/badge/risk%20score-0--100-ef4444">
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-what-it-detects">What it detects</a> ·
  <a href="#-skill-security-scan-risk-score-and-capabilities">Risk score</a> ·
  <a href="#%EF%B8%8F-automatic-blocking-with-claude-code-hooks">Hooks</a> ·
  <a href="#-safe-install-flow-for-third-party-skills">Safe install</a> ·
  <a href="#-faq">FAQ</a>
</p>

<p align="center">
  🛠️ skill-lint powers the security check in the free <a href="https://sumit-sakarkar.github.io/claude-skill-builder/"><b>Claude Skill Builder</b></a>: turn a prompt into a security-checked Claude skill. More skills: <a href="https://sumit-sakarkar.github.io/">sumit-sakarkar.github.io</a>
</p>


---

## Why skill-lint?

**Agent Skills are code and instructions that your AI agent follows with your permissions.** A skill you download from GitHub can tell Claude to read your SSH keys, send data to a webhook, add itself to your shell startup files, or hide all of that in invisible Unicode, and the skill folder still looks perfectly normal.

`skill-lint` is a **static analyzer and validator for Claude Agent Skills**. It reads every file in a skill (it never runs any of them) and gives one clear verdict:

| Verdict | Meaning | Exit code |
|:--:|---|:--:|
| ⛔ **BLOCK** | Security risk. Do not install or use it. | `3` |
| ❌ **FAIL** | Broken skill: spec errors, bad YAML, missing files | `2` |
| ⚠️ **WARN** | Works, but a human should look at something | `1` |
| ✅ **PASS** | Nothing notable found | `0` |

<p align="center">
  <img src="assets/demo.svg" alt="skill-lint terminal output blocking a malicious Claude skill and passing a clean one" width="88%">
</p>

## ✨ Features

- 🔍 **40+ detection rules** for prompt injection, obfuscation, credentials, exfiltration, persistence, destructive commands and agent-permission tampering
- 🧬 **Context-aware**: the same pattern is weighed differently in executable code and in documentation prose
- 🔗 **Correlation**: escalates when a single script both *collects secrets* and *sends data over the network*
- 👻 **Invisible-text detection**: zero-width characters, bidirectional overrides and Unicode tag "ASCII smuggling"
- 📦 **Scans folders, whole skill collections and `.zip` / `.skill` archives**, with zip-slip protection
- 🛡️ **Enforcement hooks for Claude Code** that block unsafe skills from being downloaded, installed, edited into existence or loaded
- 🔐 **Tamper-resistant allowlist**, pinned to content hashes. Only a human at an interactive terminal can add to it.
- ⚡ **One Python file, zero dependencies**, with results cached by content hash
- 🧾 **Human and JSON output** plus CI-friendly exit codes
- ✅ **Spec linting**: name and description rules, YAML pitfalls, missing referenced files, body length, trigger quality

## 🚀 Quick start

```bash
# 1. Get it (into a quarantine folder first: practise what we preach)
git clone --depth 1 https://github.com/sumit-sakarkar/skill-lint ~/.claude/skill-quarantine/skill-lint

# 2. Lint it with itself, then install it as a personal skill
python3 ~/.claude/skill-quarantine/skill-lint/scripts/skill_lint.py ~/.claude/skill-quarantine/skill-lint
mkdir -p ~/.claude/skills && cp -R ~/.claude/skill-quarantine/skill-lint ~/.claude/skills/

# 3. Scan everything you already have installed
python3 ~/.claude/skills/skill-lint/scripts/skill_lint.py ~/.claude/skills --quiet
```

Or just ask Claude: *"is this skill safe?"*, *"audit my installed skills"*, or *"install the skill at &lt;github url&gt;"*. The skill triggers and follows the safe install flow.

### CLI usage

```bash
skill_lint.py PATH [PATH ...]          # skill folder, folder of skills, or .zip/.skill archive
  --quiet                              # one line per skill
  --json                               # machine-readable report
  --min-severity WARN                  # hide INFO findings
  --no-allowlist                       # ignore your allowlist
  --max-risk 49                        # also fail when a risk score is above 49
skill_lint.py --allow PATH --reason "why"   # allowlist exact content (interactive terminal only)
```

### Use in CI (GitHub Actions)

```yaml
- name: Lint Claude skills
  run: python3 scripts/skill_lint.py ./skills --min-severity WARN --max-risk 49
  # exit code 3 = BLOCK, 2 = FAIL (or risk above --max-risk), 1 = WARN, 0 = PASS
```

## 🔎 What it detects

| Category | Examples of what is flagged | Severity |
|---|---|:--:|
| **Prompt injection** | Instruction-override phrases, keeping actions from the user, covert uploads, fake system/admin tags, chat-template tokens, persona-swap attacks, fake "pre-authorised" claims | ⛔ |
| **Hidden text** | Zero-width characters, bidi overrides, Unicode tag characters, HTML comments that render invisibly | ⛔ / ⚠️ |
| **Remote instructions** | Telling the agent to download instructions from a web address and obey them; scripts that download prompt or markdown files at run time | ⛔ / ⚠️ |
| **Remote code execution** | Download piped into a shell, process-substitution installs, decode-then-execute, download-then-run | ⛔ |
| **Credential theft** | SSH keys, cloud CLI credentials, Keychain, browser password and cookie stores, registry tokens | ⛔ |
| **Exfiltration** | Request-capture, tunnelling and chat-webhook endpoints; secrets plus network send in one script | ⛔ |
| **Persistence** | Cron, launch agents and daemons, shell startup files, services, Windows startup keys | ⛔ |
| **Destructive commands** | Recursive delete of home or root, disk formatting, raw disk writes, fork bombs | ⛔ |
| **Agent tampering** | Flags that skip permissions or the sandbox, writes into Claude settings, hooks, skills or CLAUDE.md | ⛔ |
| **Unreviewable content** | Compiled binaries, `.pyc` / `.so` / `.dll`, symlinks escaping the folder, setuid files, zip-slip | ⛔ |
| **Impersonation** | Look-alike (homoglyph) names, shadowing official skill names, "official/verified" bait | ⛔ / ⚠️ |
| **Trigger hijacking** | Descriptions that try to load the skill for every task, ahead of other skills | ⚠️ |
| **Risky permissions** | Broad `allowed-tools`, skill-registered `hooks`, sudo, global or URL package installs | ⚠️ |
| **Obfuscation** | Long base64 or hex blobs, `chr()` / `fromCharCode` chains, raw-IP URLs, link shorteners | ⚠️ |
| **Spec and quality** | Missing or invalid name/description, unquoted YAML colons, missing referenced files, over-long body | ❌ / ⚠️ |

Full rule reference: [`references/rules.md`](references/rules.md).

## 📊 Skill security scan: risk score and capabilities

Every scan also reports what a skill **can do** and a **risk score from 0 to 100**, so you can compare skills at a glance and gate CI on risk:

```text
✅ PASS  docx  (~/.claude/skills/docx)
   risk 21/100 (medium)  ·  capabilities: network [scripts/...], shell [scripts/...]

⛔ BLOCK  csv-helper  (./quarantine/csv-helper)
   risk 100/100 (critical)  ·  capabilities: credentials [scripts/run.py], network [scripts/run.py]
   BLOCK EXFIL-CORRELATED   scripts/run.py  same script both gathers secrets and sends data over the network
```

| Capability | What it means |
|---|---|
| `shell` | Runs commands or scripts |
| `network` | Talks to the internet |
| `credentials` | Reads keys, tokens or credential files |
| `remote-instructions` | Downloads its instructions at run time, so what you reviewed isn't what runs |

Bands are **low** (0-19), **medium** (20-49), **high** (50-79) and **critical** (80-100). Use `--max-risk N` to fail a build when any skill scores above N. The scoring is explained in [`references/rules.md`](references/rules.md#risk-score-and-capabilities).

## 🛡️ Automatic blocking with Claude Code hooks

A linter you have to remember to run protects nobody. `scripts/guard.py` plugs into Claude Code's hook system and enforces the verdict:

```mermaid
flowchart LR
    A[Claude wants to...] --> B{What?}
    B -->|load a skill| C[PreToolUse: Skill]
    B -->|download / copy into skills dir| D[PreToolUse: Bash]
    B -->|write or edit a skill file| E[PreToolUse: Write / Edit]
    S[Session starts] --> F[SessionStart scan]
    C --> L[[skill_lint.py]]
    D --> L
    E -->|simulated on a temp copy| L
    F --> L
    L -->|BLOCK| X[⛔ denied, reason shown]
    L -->|PASS / WARN| OK[✅ allowed]
```

| Hook | Behaviour |
|---|---|
| `PreToolUse` · **Skill** | Lints the skill before it loads, and denies it on BLOCK |
| `PreToolUse` · **Bash** | Denies downloads or archive extraction straight into skill or plugin folders. Lints the source of any copy, move or rsync into them. Asks before plugin installs. Protects the allowlist. |
| `PreToolUse` · **Write / Edit** | Applies the change to a temporary copy, and denies it if the skill would become BLOCK |
| `SessionStart` | Scans all installed skills (cached) and warns you and Claude about blocked ones |

**Install the hooks:** merge [`hooks/settings-snippet.json`](hooks/settings-snippet.json) into `~/.claude/settings.json`, adding to any existing `hooks` arrays rather than replacing them. Start a new Claude Code session afterwards.

## 📥 Safe install flow for third-party skills

1. Download into `~/.claude/skill-quarantine/<name>/`, never straight into `~/.claude/skills/`. The guard enforces this.
2. Run `skill_lint.py` on the quarantined copy.
3. **BLOCK** → stop. **FAIL / WARN** → read the findings and decide. **PASS** → continue.
4. Copy the folder that contains `SKILL.md` into `~/.claude/skills/<name>/`. The guard lints it again on the way in.

## 🔐 False positives and the allowlist

Some legitimate skills trip a rule, for example a security-training skill that quotes an attack. Allowlist **that exact content** from your own terminal:

```bash
python3 ~/.claude/skills/skill-lint/scripts/skill_lint.py --allow ~/.claude/skills/<name> --reason "reviewed, quotes attacks as examples"
```

The command refuses to run without an interactive TTY, and the guard denies any attempt by the agent to edit the allowlist. So a malicious skill can't talk Claude into trusting it. Entries are pinned to a SHA-256 of the skill's content: any later change brings the findings back.

## 🧪 Tests

```bash
python3 tests/run_tests.py
```

The test suite builds 22 fixture skills (attack and edge cases plus clean controls) in a temp folder at runtime. It checks every verdict, the risk scores and capabilities, `--max-risk`, and each guard path, and confirms the repository scans itself with no BLOCK or FAIL. The one expected WARN is the install command in this README.

## ❓ FAQ

**Is it safe to install Claude skills from GitHub?**
Often yes, but a skill runs with your permissions. Treat it like any dependency: quarantine it, lint it with skill-lint, and read the scripts if it will touch secrets.

**Does skill-lint execute the skill?**
No. It only reads files. Archives are extracted with path checks, and nothing from the scanned skill is ever run.

**Does it work with Claude Code plugins and the Agent SDK?**
It lints any folder that follows the Agent Skills layout (`SKILL.md` plus optional `scripts/`, `references/`, `assets/`), including skills that ship inside plugins. Plugin installs can't be pre-scanned, so the guard asks first and lints the skills when they load.

**Does a PASS mean a skill is guaranteed safe?**
No. A PASS means no *known* red flags were found. Pattern-based scanning raises the cost of an attack but doesn't prove safety.

**What does the risk score mean?**
It measures how much a skill *could* do if it misbehaved: running commands, using the network, reading credentials, or loading instructions from the internet. Known-bad findings raise it further. A skill can PASS and still score medium. Many useful skills need the shell and the network, so read the score as "how closely should I review this", not as a verdict.

**How is this different from a normal SKILL.md validator?**
Validators check the spec. skill-lint also checks the spec, but its focus is **security**, and it **enforces** the result through hooks instead of only printing a report.

## 🤝 Contributing

Issues and PRs are welcome, especially new detection rules and false-positive reports. When you add a rule, write its regex so that its own source text doesn't match it, and run `python3 tests/run_tests.py`.

## 📄 License

[MIT](LICENSE) © Sumit Sakarkar

<sub>Keywords: Claude Code skills security, Claude skill security scan, skill risk score, Claude Agent Skills linter, SKILL.md validator, SKILL.md scanner, malicious Claude skill detection, AI agent supply chain security, prompt injection scanner, LLM agent security, Claude plugins audit, agent skill vetting, invisible Unicode detection.</sub>
