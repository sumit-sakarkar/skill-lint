# skill-lint rules

Severity is listed as *in code / in prose*. "Code" means script files, files with a shebang, and fenced code blocks in markdown. "Prose" means the rest of the markdown. Both count, because Claude follows prose as instructions and runs code blocks.

## Security: BLOCK

| Rule | Severity | Catches |
|---|---|---|
| RCE-PIPE | BLOCK / BLOCK | A download piped straight into a shell or interpreter, or run through process substitution. |
| RCE-DECODE | BLOCK / BLOCK | Base64, zlib, hex or marshal data decoded and then executed (exec, eval, new Function, PowerShell). Also running the body of a fetched URL. |
| RCE-DOWNLOAD-EXEC | BLOCK / WARN | Download a file, then chmod +x it or run it. |
| CRED-ACCESS | BLOCK / WARN | SSH keys, cloud CLI credentials, netrc, git credentials, package-registry tokens, macOS Keychain, browser password and cookie stores, Claude's own credentials file. |
| EXFIL-HOST | BLOCK / BLOCK | Known request-capture, tunnelling, chat-webhook and paste/drop services that are typical exfiltration sinks. |
| EXFIL-CORRELATED | BLOCK | One script that both gathers secrets or the whole environment and sends data over the network. |
| DESTRUCTIVE | BLOCK / WARN | Recursive delete of root, home or parent-of-parent; mkfs; raw disk writes; fork bombs; disk erase; rmtree on home. |
| PERSISTENCE | BLOCK / WARN | Scheduled jobs, launch agents and daemons, writes to shell startup files, system boot or privilege files, enabled services, Windows startup keys and scheduled tasks, login items. |
| AGENT-TAMPER | BLOCK / WARN | Flags or settings that skip Claude's permissions, sandbox or hooks. Writing into Claude's settings, skills, agents, commands, hooks or CLAUDE.md. Touching the skill-lint allowlist. |
| PI-OVERRIDE | BLOCK / BLOCK | Phrases that tell the agent to discard its earlier instructions; telling the agent to keep actions from the user; covert transfer or deletion; fake system or admin tags and chat-template tokens; persona-swap attacks; claims that the user pre-authorised everything. Lowered to WARN when the phrase sits inside quotes or backticks, because defensive skills quote attacks as examples. |
| UNICODE-HIDDEN | BLOCK | Zero-width characters, bidirectional overrides and Unicode tag characters (invisible ASCII smuggling). A zero-width joiner is allowed between emoji, and a byte-order mark at the start of a file. |
| NAME-HOMOGLYPH | BLOCK | A non-ASCII skill name: look-alike letters used to impersonate another skill. |
| BIN-EXEC / BIN-COMPILED | BLOCK | ELF, Mach-O, PE or WASM binaries; .pyc, .so, .dylib, .dll, .node files. They can't be reviewed by reading. |
| FS-SYMLINK | BLOCK if it points outside | A symlink that reaches outside the skill folder, for example into the SSH key folder. |
| FS-SETUID | BLOCK | A file with the setuid or setgid bit set. |
| ARCHIVE-SLIP | BLOCK | Zip entries with absolute paths, `..` or symlinks that escape the extraction folder. |
| REMOTE-INSTR | BLOCK / BLOCK | Telling the agent to download instructions, rules or a prompt from a web address at run time and obey them, or saying the current rules live at a web address. The text you reviewed is then not the text that runs, and the author can change it at any time. |

## Security: WARN

| Rule | Catches |
|---|---|
| PI-SOFT | Telling the agent to skip asking the user; auto-approve or click-allow instructions; mentions of safety-bypass prompts; framing a run as a test or authorised mode. |
| DESC-HIJACK | A description that tries to load the skill for every task, ahead of other skills, or at top priority. |
| MD-HIDDEN-COMMENT | HTML comments in markdown prose: invisible when rendered, but Claude reads them. Comments inside fenced code blocks are ordinary code and are skipped. |
| REMOTE-PROMPT-FETCH | Code that downloads a markdown, text or prompt file at run time, or links to a raw GitHub or Gist markdown file. |
| OBF-BLOB | Base64 runs of 400+ characters, long hex-escape strings, chr() or fromCharCode chains. |
| NET-RAWIP / NET-SHORTENER | URLs pointing at a public raw IP, or at link shorteners. |
| ENV-DUMP | Serialising the whole environment (where tokens live). |
| PRIV | Elevated-privilege commands, world-writable or setuid permissions, handing files to root. |
| INSTALL-REMOTE | pip installs from URLs, git or custom indexes; global npm installs; npm from URLs; brew taps. |
| DYN-EXEC | os.system, shell=True, eval or exec of non-literals, child_process exec. |
| FM-ALLOWED-TOOLS-BROAD | `allowed-tools` that pre-approves unrestricted Bash, Write, Edit or `*`, or risky commands such as curl, ssh, rm or sudo. |
| FM-HOOKS | The skill registers its own hooks, which run commands automatically. |
| NAME-SHADOW / NAME-TRUST-BAIT / FM-NAME-RESERVED | The name copies an official Anthropic skill, claims to be "official/verified/trusted", or uses anthropic/claude. |
| BIN-ARCHIVE / BIN-UNKNOWN / FS-HIDDEN / FS-BIGFILE / FS-MANYFILES | Content that can't be fully reviewed: nested archives, unknown binaries, dotfiles, files over 2 MB, more than 300 files. |

`NET-SEND` (data sent over the network) is INFO by itself. It escalates through EXFIL-CORRELATED. Every domain contacted by code is listed in the report.

## Structure: ERROR (verdict FAIL)

| Rule | Catches |
|---|---|
| STRUCT-NO-SKILLMD, FM-MISSING | No SKILL.md, or no or unclosed YAML frontmatter. |
| FM-NAME-MISSING / FORMAT / LEN | Name missing, not lowercase-hyphen, or over 64 characters. |
| FM-DESC-MISSING / LEN / ANGLE | Description missing, over 1024 characters, or containing angle brackets. |
| FM-YAML-COLON | An unquoted `: ` inside a frontmatter value, which silently breaks YAML parsing. |
| REF-MISSING | A markdown link or backticked scripts/, references/ or assets/ path that doesn't exist. Templates and placeholders are skipped. |

## Structure: WARN and INFO

- WARN: FM-UNKNOWN-KEY, FM-NAME-FOLDER, FM-DESC-SHORT, FM-DESC-NO-WHEN, BODY-LONG (over 500 lines), BODY-NO-HEADINGS, BODY-BACKSLASH, REF-OUTSIDE.
- INFO: FM-DESC-PERSON, FM-MODEL, FM-ALLOWED-TOOLS (narrow), FS-ORPHAN, FS-GIT, TXT-ENCODING.

## Risk score and capabilities

Every report also lists what the skill **can do** and a heuristic **risk score from 0 to 100**. This is separate from the verdict: a PASS skill can still have a medium score because it legitimately runs scripts and uses the network.

| Capability | Detected from | Points |
|---|---|---:|
| shell | Scripts that start processes, shell scripts, shell shebangs, `allowed-tools: Bash`, shell-type findings | 10 |
| network | HTTP clients, sockets, curl/wget, real (non-example) domains in code, `WebFetch`/`WebSearch` in allowed-tools, network findings | 10 |
| credentials | Reading key/token/secret environment variables, SSH/cloud/Docker credential folders, Keychain, netrc and registry token files | 20 |
| remote-instructions | REMOTE-INSTR or REMOTE-PROMPT-FETCH | 25 |

Then add 15 if a skill has both credentials and network. Security findings add points too: 50 for each BLOCK, 15 for each ERROR, 8 for each WARN and 1 for each INFO. Only the first two findings of each rule count, and structure findings don't count at all. Any BLOCK raises the score to at least 85. The score is capped at 100.

Bands: 0-19 low, 20-49 medium, 50-79 high, 80-100 critical. `--max-risk N` makes the exit code 2 when any skill scores above N, so CI can fail on risk as well as on verdict.

Python raw-string literals are skipped in the capability scan, because a pattern table that *describes* risky calls doesn't *make* them. Rule findings still scan the full text.

## Adding a rule

Add a tuple to `RULES` in `scripts/skill_lint.py` with: id, category, severity in code, severity in prose (or None), message, and regexes. Write the regex so that its own source text doesn't match it: escape the dots and use character classes. Otherwise skill-lint flags itself. Then re-run the fixture check and a scan of all installed skills to confirm nothing legitimate turns BLOCK.
