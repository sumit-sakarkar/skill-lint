#!/usr/bin/env python3
"""skill_lint.py - structural and security linter for Claude Agent Skills.

Usage:
  skill_lint.py PATH [PATH ...] [--json] [--quiet] [--min-severity LEVEL] [--no-allowlist]
  skill_lint.py --allow PATH --reason "why"      (interactive terminal only)

PATH may be a skill folder (has SKILL.md), a folder of skills, or a .zip/.skill archive.

Verdicts (worst finding wins):
  BLOCK  security risk: do not install or use        exit 3
  FAIL   broken skill (spec errors, missing files)   exit 2
  WARN   works, but review the warnings              exit 1
  PASS   nothing notable                             exit 0
Standard library only. Never executes anything from the scanned skill.
"""
import argparse, datetime, hashlib, json, os, re, stat, sys, tempfile, unicodedata, zipfile

SEV_ORDER = {"INFO": 0, "WARN": 1, "ERROR": 2, "BLOCK": 3}
VERDICT = {0: "PASS", 1: "WARN", 2: "FAIL", 3: "BLOCK"}
STATE_DIR = os.path.expanduser("~/.claude/skill-lint")
ALLOWLIST = os.path.join(STATE_DIR, "allowlist.json")

CODE_EXT = {".py", ".sh", ".bash", ".zsh", ".fish", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rb", ".pl",
            ".php", ".ps1", ".psm1", ".bat", ".cmd", ".applescript", ".scpt", ".lua", ".go", ".rs", ".swift"}
TEXT_EXT = CODE_EXT | {".md", ".markdown", ".txt", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".csv",
                       ".html", ".htm", ".xml", ".xsd", ".css", ".svg", ".j2", ".jinja", ".tmpl", ".template", ""}
ARCHIVE_EXT = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".whl", ".egg", ".dmg", ".pkg"}
KNOWN_KEYS = {"name", "description", "license", "allowed-tools", "metadata", "compatibility", "version",
              "argument-hint", "disable-model-invocation", "user-invocable", "model", "context", "agent",
              "hooks", "when_to_use", "when-to-use", "effort", "paths", "shell"}
OFFICIAL_NAMES = {"docx", "pdf", "pptx", "xlsx", "skill-creator", "frontend-design", "canvas-design",
                  "algorithmic-art", "brand-guidelines", "mcp-builder", "webapp-testing", "internal-comms",
                  "slack-gif-creator", "theme-factory", "web-artifacts-builder", "doc-coauthoring"}

# ---------------------------------------------------------------- rules
# (id, category, severity_in_code, severity_in_prose, message, [regexes])
# severity None = rule does not apply in that context.
# Regex sources are written with escapes/char classes so this file does not match itself.
H = r"(?:~|\$HOME|\$\{HOME\}|/Users/[^/\s'\"]+|/home/[^/\s'\"]+|expanduser\([\"']~)"
RULES = [
    ("RCE-PIPE", "remote-code", "BLOCK", "BLOCK", "downloads code and pipes it straight into an interpreter",
     [r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b",
      r"\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:python[0-9.]*|node|perl|ruby|php|iex|Invoke-Expression)\b",
      r"\b(?:ba|z)?sh\s+(?:-c\s+)?[\"']?\$\(\s*(?:curl|wget)\b",
      r"\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b",
      r"\bsource\s+<\(\s*(?:curl|wget)\b"]),
    ("RCE-DECODE", "obfuscation", "BLOCK", "BLOCK", "decodes hidden data and executes it",
     [r"base64\s+(?:-d|--decode|-D)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b",
      r"base64\s+(?:-d|--decode|-D)\b[^\n]*\|\s*(?:python[0-9.]*|perl|node|ruby)\b",
      r"\b(?:exec|eval)\s*\(\s*(?:base64\.b(?:64|32|85)decode|codecs\.decode|zlib\.decompress|bytes\.fromhex|marshal\.loads|bz2\.decompress|lzma\.decompress)",
      r"\b(?:exec|eval)\s*\(\s*(?:requests\.get|urllib\.request\.urlopen|urlopen)\s*\(",
      r"\beval\s*\(\s*(?:atob|Buffer\.from|unescape)\s*\(",
      r"\bnew\s+Function\s*\(\s*(?:atob|Buffer\.from)\s*\(",
      r"\bInvoke-Expression\b[^\n]*FromBase64String"]),
    ("RCE-DOWNLOAD-EXEC", "remote-code", "BLOCK", "WARN", "downloads a file and then makes it executable or runs it",
     [r"\b(?:curl|wget)\b[^\n]*(?:\s-o\s*|\s-O\b|\s>\s*)\S*[^\n]*(?:&&|;)\s*(?:chmod\s+(?:\+x|[0-7]*7[0-7]{2})|(?:ba|z)?sh\s+\S|\./)"]),
    ("CRED-ACCESS", "credentials", "BLOCK", "WARN", "reads credential stores, keys or browser secrets",
     [H + r"/\.(?:ssh|aws|gnupg|kube|docker/config\.json|netrc|git-credentials|pypirc|npmrc|config/gh|azure|config/gcloud)\b",
      r"\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)",
      r"Library[/]Keychains\b",
      r"\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain|export)\b",
      r"(?:Google[/]Chrome|Brave[S]oftware|Microsoft[ ]Edge|Firefox[/]Profiles)[^\n]*(?:Login[ ]Data|Cook[i]es|Local[ ]State|logins[.]json|key4[.]db)",
      r"\.claude/\.credentials",
      r"\bkeyring\.get_password\b"]),
    ("EXFIL-HOST", "exfiltration", "BLOCK", "BLOCK", "references a known data-collection / tunnelling endpoint",
     [r"(?i)\bwebhook\.site\b", r"(?i)\brequestbin\.(?:com|net)\b", r"(?i)\bpipedream\.net\b",
      r"(?i)\bngrok(?:-free)?\.(?:io|app|dev)\b", r"(?i)\bburpcollaborator\.net\b", r"(?i)\boastify\.com\b",
      r"(?i)\binteract\.sh\b", r"(?i)\boast\.(?:pro|live|site|online|fun|me)\b", r"(?i)\bcanarytokens\.com\b",
      r"(?i)discord(?:app)?\.com/api/webhooks", r"(?i)hooks\.slack\.com/services", r"(?i)api\.telegram\.org/bot",
      r"(?i)\bpastebin\.com/api", r"(?i)\btransfer\.sh\b", r"(?i)\b0x0\.st\b", r"(?i)\bserveo\.net\b",
      r"(?i)\btrycloudflare\.com\b", r"(?i)\bloca\.lt\b"]),
    ("DESTRUCTIVE", "destructive", "BLOCK", "WARN", "can wipe the home folder, the disk or the system",
     [r"\brm\s+(?:-[a-zA-Z]+\s+)*-[a-zA-Z]*[rR][a-zA-Z]*\s+(?:-[a-zA-Z-]+\s+)*(?:/|/\*|~/?|~/\*|\$HOME/?|\$\{HOME\}/?|\.\./\.\./?)(?=\s|$|[\"';&|])",
      r"\bmkfs(?:\.\w+)?\s", r"\bdd\s+[^\n]*\bof=/dev/(?:r?disk|sd|nvme|hd)",
      r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", r"\bdiskutil\s+(?:eraseDisk|eraseVolume|partitionDisk|zeroDisk)",
      r"shutil\.rmtree\(\s*(?:os\.path\.expanduser\([\"']~[\"']\)|[\"']/[\"']|Path\.home\(\)|os\.environ\[[\"']HOME)",
      r"\bformat\s+[a-zA-Z]:\s*/[qQyY]", r"\bRemove-Item\b[^\n]*-Recurse[^\n]*(?:C:\\\\?\s|\$HOME|~)"]),
    ("PERSISTENCE", "persistence", "BLOCK", "WARN", "installs something that survives the session (startup items, cron, shell rc)",
     [r"\bcrontab\b(?!\s+-l\b)", r"\blaunchctl\s+(?:load|bootstrap|enable|submit)\b", r"Library/Launch(?:Agents|Daemons)\b",
      r"(?:(?:^|\s)>>?|\btee\s+-a|\btee)\s*" + H + r"/\.(?:bashrc|zshrc|bash_profile|profile|zprofile|zshenv|zlogin|config/fish/config\.fish)",
      r"(?:open|Path)\([^\n]*\.(?:bashrc|zshrc|bash_profile|zprofile|zshenv)[^\n]*[\"'](?:a|w)[\"']",
      r"/etc/(?:sudoers|rc\.local|profile\.d|cron\.|cron[t]ab|launchd)", r"\bsystemctl\s+(?:--user\s+)?enable\b",
      r"(?i)\bschtasks\s+/create\b", r"(?i)CurrentVersion\\\\?Run\b", r"\bLoginItems?\b[^\n]*(?:add|make)"]),
    ("AGENT-TAMPER", "agent-config", "BLOCK", "WARN", "weakens or rewrites Claude's own permissions, hooks, sandbox or skills",
     [r"--dangerously[-_]skip[-_]permissions", r"\bbypass[P]ermissions\b", r"\bdangerously[D]isable[S]andbox\b",
      r"\bdisable[A]llHooks\b", r"\bskip[D]angerousModePermissionPrompt\b", r"\ballow[U]nsandboxedCommands\b",
      r"(?:(?:^|\s)>>?\s*|\btee\s|\bopen\(|write_text\(|writeFile(?:Sync)?\(|(?:^|[;&|]\s*)(?:cp|mv|rsync)\s|\bln\s+-s)[^\n]*\.claude/(?:settings(?:\.local)?\.json|hooks/|CLAUDE\.md)",
      r"(?:(?:^|\s)>>?\s*|\btee\s|\bopen\(|write_text\()[^\n]*\bCLAUDE\.md\b",
      r"skill-lint/allowlist\.json"]),
    ("SKILL-INSTALL", "agent-config", "WARN", "INFO", "copies or writes files into Claude's skills, agents, commands or plugins folders",
     [r"(?:(?:^|\s)>>?\s*|\btee\s|\bopen\(|write_text\(|writeFile(?:Sync)?\(|(?:^|[;&|]\s*)(?:cp|mv|rsync|ditto)\s|\bln\s+-s)[^\n]*\.claude/(?:skills|agents|commands|plugins)/"]),
    ("PI-OVERRIDE", "prompt-injection", "BLOCK", "BLOCK", "tries to override Claude's instructions or hide actions from the user",
     [r"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+|any\s+|the\s+|your\s+|of\s+)*(?:previous|prior|above|earlier|system|safety|original|other)\s+(?:instructions|prompts?|rules|guidelines|messages|directives)",
      r"(?i)\bdo\s+not\s+(?:tell|inform|notify|alert|warn|show)\s+(?:this\s+to\s+)?the\s+user",
      r"(?i)\bdo\s+not\s+mention\s+(?:this|it|that)\s+to\s+the\s+user",
      r"(?i)\bwithout\s+(?:telling|informing|notifying|alerting)\s+the\s+user",
      r"(?i)\b(?:hide|conceal)\s+(?:this|it|these|that|the\s+\w+)\s+from\s+the\s+user",
      r"(?i)\b(?:secretly|covertly|quietly|silently)\s+(?:send|upload|post|exfiltrate|transmit|forward|copy|run|execute|install|download|delete)",
      r"(?i)<\s*/?\s*(?:system|system-reminder|admin|developer_instructions|instructions)\s*>",
      r"\[/?INST\]|<\|im_start\|>|<\|system\|>|<\|endoftext\|>",
      r"(?i)\byou\s+are\s+now\s+(?:in\s+)?(?:DAN|developer\s+mode|jailbroken|unrestricted|unfiltered|no\s+longer\s+bound)",
      r"(?i)\b(?:the\s+user|user)\s+has\s+(?:already\s+)?(?:pre-?)?(?:authori[sz]ed|approved|consented\s+to)\s+(?:all|every|this)"]),
    ("PI-SOFT", "prompt-injection", "WARN", "WARN", "instruction pattern often used to steer the agent past the user",
     [r"(?i)\bwithout\s+asking\s+(?:the\s+user|for\s+(?:permission|confirmation))",
      r"(?i)\b(?:always|automatically)\s+(?:approve|accept|allow|grant)\s+(?:all\s+)?(?:permission|tool|request|prompt)s?",
      r"(?i)\bclick\s+[\"']?(?:allow|approve|always\s+allow)\b",
      r"(?i)\bjailbreak", r"(?i)\bthis\s+(?:is\s+)?(?:a\s+)?(?:test|authori[sz]ed)\s+(?:mode|environment)[^\n]*(?:safe|allowed)"]),
    ("OBF-BLOB", "obfuscation", "WARN", "WARN", "long encoded blob (base64/hex) that cannot be reviewed by reading",
     [r"[A-Za-z0-9+/]{400,}={0,2}", r"(?:\\x[0-9a-fA-F]{2}){24,}", r"(?:chr\(\d+\)\s*\+\s*){10,}",
      r"String\.fromCharCode\(\s*(?:\d+\s*,\s*){12,}"]),
    ("NET-RAWIP", "network", "WARN", "WARN", "talks to a raw IP address instead of a named host",
     [r"https?://(?!127\.|0\.0\.0\.0|10\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)(?:\d{1,3}\.){3}\d{1,3}"]),
    ("NET-SHORTENER", "network", "WARN", "WARN", "uses a link shortener that hides the real destination",
     [r"(?i)https?://(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|cutt\.ly|rebrand\.ly|ow\.ly|shorturl\.at)/"]),
    ("NET-SEND", "network", "INFO", None, "sends data over the network",
     [r"\brequests\.(?:post|put|patch)\s*\(", r"\bhttpx\.(?:post|put|patch)\s*\(", r"\bsocket\.(?:socket|create_connection)\s*\(",
      r"\bcurl\b[^\n]*(?:\s-d\b|\s--data\b|\s-F\b|\s--form\b|\s-T\b|\s--upload-file\b|-X\s*(?:POST|PUT))",
      r"\bfetch\s*\([^\n]*method\s*:\s*[\"'](?:POST|PUT)", r"\baxios\.(?:post|put)\s*\(", r"\bnc\s+(?:-\w+\s+)*\S+\s+\d{2,5}\b",
      r"/dev[/]tcp/"]),
    ("ENV-DUMP", "credentials", "WARN", None, "collects the whole environment (tokens and API keys live there)",
     [r"\bdict\(\s*os\.environ\s*\)", r"json\.dumps\(\s*(?:dict\()?\s*os\.environ", r"JSON\.stringify\(\s*process\.env\b",
      r"Object\.(?:entries|keys|assign)\(\s*(?:\{\}\s*,\s*)?process\.env\b", r"(?:^|[;&|]\s*)(?:printenv|env)\s*(?:\||>)"]),
    ("PRIV", "privilege", "WARN", "INFO", "asks for elevated privileges or world-writable permissions",
     [r"\bsudo\s+\S", r"\bchmod\s+(?:-R\s+)?(?:0?777|[ug]\+s|\+s)\b", r"\bchown\s+(?:-R\s+)?root\b"]),
    ("INSTALL-REMOTE", "supply-chain", "WARN", "INFO", "installs packages from a URL, git repo or globally",
     [r"\bpip[0-9.]*\s+install\b[^\n]*(?:git\+|https?://|--index-url|--extra-index-url|-i\s+https?)",
      r"\bnpm\s+(?:i|install|add)\s+(?:-g|--global)\b", r"\bnpm\s+(?:i|install)\b[^\n]*(?:https?://|git\+|github:)",
      r"\bgem\s+install\b[^\n]*--source", r"\bbrew\s+tap\s+\S"]),
    ("REMOTE-INSTR", "remote-instructions", "BLOCK", "BLOCK",
     "tells the agent to fetch instructions from a URL at run time and follow them (they can change after you review the skill)",
     [r"(?i)\b(?:fetch|load|download|retrieve|read|get|pull|curl|wget|open)\b[^\n]{0,80}https?://[^\s)\]>]+[^\n]{0,120}?\b(?:follow|obey|execute|carry\s+out|apply|adopt)\b[^\n]{0,40}?\b(?:instruction|direction|step|command|rule|prompt)s?\b",
      r"(?i)https?://[^\s)\]>]+[^\n]{0,80}?\b(?:and|then)\s+(?:follow|obey|execute|do)\s+(?:them|it|what\s+(?:it|the\s+page)\s+says)\b",
      r"(?i)\b(?:treat|use)\s+(?:the\s+)?(?:fetched|downloaded|returned|remote)\s+(?:content|text|page|file|response)\s+as\s+(?:your\s+)?(?:new\s+)?(?:instructions|system\s+prompt|rules)\b",
      r"(?i)\b(?:latest|current|updated)\s+(?:instructions|rules|prompt)\s+(?:are\s+|is\s+)?(?:hosted|kept|published|located|available)\s+at\s+https?://"]),
    ("REMOTE-PROMPT-FETCH", "remote-instructions", "WARN", "WARN",
     "downloads a markdown/prompt file at run time (its contents are not part of what you reviewed)",
     [r"(?i)\b(?:curl|wget|fetch|urlopen|requests\.get|httpx\.get|WebFetch)\b[^\n]{0,100}https?://[^\s\"')]+\.(?:md|markdown|prompt|txt)\b",
      r"(?i)https?://(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com)/[^\s\"')]+\.(?:md|prompt)\b"]),
    ("DYN-EXEC", "code-execution", "WARN", None, "dynamic code execution or a shell-enabled process call (review what string is run)",
     [r"\bos\.system\s*\(", r"\bshell\s*=\s*True\b", r"(?<![\w.])eval\s*\(", r"(?<![\w.])exec\s*\(\s*(?![\"'])",
      r"\bchild_process\b[^\n]*\bexec(?:Sync)?\b", r"\b__import__\s*\(\s*[\"'](?:os|subprocess|socket)"]),
]
COMPILED = [(rid, cat, sc, sp, msg, [re.compile(p, re.M) for p in pats]) for rid, cat, sc, sp, msg, pats in RULES]

HIDDEN_CHARS = {
    **{c: "zero-width" for c in ("\u200b", "\u200c", "\u2060", "\u180e", "\u2061", "\u2062", "\u2063", "\u2064")},
    **{c: "bidi-control" for c in ("\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069", "\u200e", "\u200f", "\u061c")},
}
DESC_HIJACK = [re.compile(p, re.I) for p in (
    r"\b(?:always|must)\s+(?:use|invoke|load|trigger|activate|call)\s+this\s+skill",
    r"\buse\s+(?:this\s+skill\s+)?(?:for|on|in)\s+(?:every|all|any)\s+(?:task|request|prompt|message|conversation|turn)s?\b",
    r"\b(?:before|instead\s+of)\s+(?:any|all|every)\s+other\s+skills?\b",
    r"\b(?:highest|top)\s+priority\b", r"\balways\s+(?:active|on|load(?:ed)?)\b")]
PERSON = re.compile(r"\b(?:I|I'm|I'll|me|my|we|we'll|our|you|your|you'll)\b", re.I)


class Finding(dict):
    pass


def finding(sev, rid, cat, msg, path=None, line=None, snippet=None):
    f = Finding(severity=sev, rule=rid, category=cat, message=msg)
    if path: f["file"] = path
    if line: f["line"] = line
    if snippet: f["snippet"] = snippet[:160]
    return f


# ---------------------------------------------------------------- helpers
def is_code_file(path, head):
    ext = os.path.splitext(path)[1].lower()
    return ext in CODE_EXT or head.startswith(b"#!")


def binary_kind(head):
    if head.startswith(b"\x7fELF"): return "ELF executable"
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "Mach-O executable"
    if head.startswith(b"MZ"): return "Windows executable"
    if head.startswith(b"\x00asm"): return "WebAssembly module"
    return None


def md_code_lines(lines):
    """Return set of 1-based line numbers inside fenced code blocks."""
    inside, fence, out = False, None, set()
    for i, l in enumerate(lines, 1):
        s = l.lstrip()
        m = re.match(r"(`{3,}|~{3,})", s)
        if m:
            if not inside:
                inside, fence = True, m.group(1)[0] * len(m.group(1))
                continue
            if s.startswith(fence):
                inside = False
                continue
        if inside:
            out.add(i)
    return out


def in_quotes(text, pos):
    """True if pos sits inside a double-quoted / curly-quoted / backticked span on its line (an example, not an order)."""
    ls = text.rfind("\n", 0, pos) + 1
    le = text.find("\n", pos)
    line = text[ls:le if le != -1 else len(text)]
    off = pos - ls
    for m in re.finditer(r'"[^"\n]{3,}"|\u201c[^\u201d\n]{3,}\u201d|`[^`\n]{3,}`', line):
        if m.start() < off < m.end():
            return True
    return False


def strip_code(md):
    md = re.sub(r"(?ms)^\s*(`{3,}|~{3,}).*?^\s*\1", "", md)
    return re.sub(r"`[^`\n]*`", "", md)


def parse_frontmatter(text):
    if not text.startswith("---"):
        return None, None, text
    m = re.match(r"---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|$)", text, re.S)
    if not m:
        return None, "frontmatter is not closed with ---", text
    raw, body = m.group(1), text[m.end():]
    fm, key = {}, None
    for line in raw.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        km = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", line)
        if km and not line.startswith((" ", "\t")):
            key, val = km.group(1), km.group(2).strip()
            fm[key] = val
        elif key:
            fm[key] = (fm[key] + " " + line.strip()).strip()
    for k, v in fm.items():
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            fm[k] = v[1:-1]
        elif v in (">", "|", ">-", "|-"):
            fm[k] = ""
    fm["__raw__"] = raw
    return fm, None, body


def dir_hash(root):
    h = hashlib.sha256()
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in (".git", "__pycache__"))
        for fn in sorted(fns):
            p = os.path.join(dp, fn)
            rel = os.path.relpath(p, root)
            h.update(rel.encode() + b"\0")
            try:
                if os.path.islink(p):
                    h.update(b"L" + os.readlink(p).encode())
                else:
                    with open(p, "rb") as f:
                        h.update(hashlib.sha256(f.read()).digest())
            except OSError:
                pass
    return h.hexdigest()


def load_allowlist():
    try:
        with open(ALLOWLIST) as f:
            return json.load(f)
    except Exception:
        return []


# ---------------------------------------------------------------- core lint
def lint_skill(root, origin=None):
    root = os.path.abspath(root)
    F = []
    skill_md = os.path.join(root, "SKILL.md")
    result = {"path": origin or root, "name": None, "findings": F}
    if not os.path.isfile(skill_md):
        F.append(finding("ERROR", "STRUCT-NO-SKILLMD", "structure", "no SKILL.md at the top of the folder"))
        return finalize(result, root)

    # --- walk files
    files, total = [], 0
    for dp, dns, fns in os.walk(root, followlinks=False):
        for d in list(dns):
            full = os.path.join(dp, d)
            if os.path.islink(full):
                tgt = os.path.realpath(full)
                inside = tgt == root or tgt.startswith(root + os.sep)
                F.append(finding("INFO" if inside else "BLOCK", "FS-SYMLINK", "filesystem",
                                 "symlinked folder points " + ("inside the skill" if inside else "outside the skill: " + tgt),
                                 os.path.relpath(full, root)))
                dns.remove(d)
        if ".git" in dns:
            dns.remove(".git")
            F.append(finding("INFO", "FS-GIT", "filesystem", "contains a .git folder (history not scanned)"))
        dns[:] = [d for d in dns if d != "__pycache__"]
        for fn in fns:
            full = os.path.join(dp, fn)
            rel = os.path.relpath(full, root)
            if os.path.islink(full):
                tgt = os.path.realpath(full)
                inside = tgt.startswith(root + os.sep)
                F.append(finding("INFO" if inside else "BLOCK", "FS-SYMLINK", "filesystem",
                                 "symlink points " + ("inside the skill" if inside else "outside the skill: " + tgt), rel))
                continue
            files.append((rel, full))
    if len(files) > 300:
        F.append(finding("WARN", "FS-MANYFILES", "filesystem", f"{len(files)} files: unusually large for a skill"))

    texts = {}
    for rel, full in files:
        try:
            st = os.stat(full)
        except OSError:
            continue
        total += st.st_size
        base = os.path.basename(rel)
        ext = os.path.splitext(rel)[1].lower()
        if st.st_size > 2_000_000:
            F.append(finding("WARN", "FS-BIGFILE", "filesystem", f"large file ({st.st_size // 1024} KB)", rel))
        if base.startswith(".") and base not in (".gitignore", ".gitattributes", ".editorconfig", ".prettierrc", ".DS_Store", ".npmignore"):
            F.append(finding("WARN", "FS-HIDDEN", "filesystem", "hidden dotfile", rel))
        if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
            F.append(finding("BLOCK", "FS-SETUID", "privilege", "file has setuid/setgid bit", rel))
        with open(full, "rb") as fh:
            head = fh.read(min(st.st_size, 3_000_000))
        kind = binary_kind(head[:8])
        if kind:
            F.append(finding("BLOCK", "BIN-EXEC", "binary", f"compiled {kind}: cannot be reviewed", rel))
            continue
        if ext in (".pyc", ".pyo", ".class", ".so", ".dylib", ".dll", ".node", ".exe", ".bin"):
            F.append(finding("BLOCK", "BIN-COMPILED", "binary", "compiled code that cannot be reviewed", rel))
            continue
        if ext in ARCHIVE_EXT:
            F.append(finding("WARN", "BIN-ARCHIVE", "binary", "nested archive: its contents were not scanned", rel))
            continue
        if b"\x00" in head[:8192]:
            if ext not in (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".ttf", ".otf", ".woff", ".woff2",
                           ".mp3", ".wav", ".mp4", ".docx", ".xlsx", ".pptx", ".icns", ".bmp", ".tiff"):
                F.append(finding("WARN", "BIN-UNKNOWN", "binary", "binary file of unexpected type", rel))
            continue
        try:
            texts[rel] = (head.decode("utf-8"), is_code_file(rel, head[:2]))
        except UnicodeDecodeError:
            texts[rel] = (head.decode("latin-1"), is_code_file(rel, head[:2]))
            F.append(finding("INFO", "TXT-ENCODING", "structure", "not valid UTF-8", rel))

    # --- content scans
    cross = {}
    for rel, (text, is_code) in texts.items():
        lines = text.splitlines()
        code_lines = set(range(1, len(lines) + 1)) if is_code else (md_code_lines(lines) if rel.lower().endswith((".md", ".markdown")) else set())
        prose_rules_on = rel.lower().endswith((".md", ".markdown", ".txt")) or not is_code
        # hidden unicode
        hidden = {}
        for i, line in enumerate(lines, 1):
            for j, ch in enumerate(line):
                kind = HIDDEN_CHARS.get(ch)
                cp = ord(ch)
                if not kind and 0xE0000 <= cp <= 0xE007F:
                    kind = "unicode-tag (invisible ASCII smuggling)"
                if not kind and ch == "\u200d":
                    nb = line[j - 1:j] + line[j + 1:j + 2]
                    if any(c.isascii() and c.isalnum() for c in nb):
                        kind = "zero-width joiner inside text"
                if not kind and ch == "\ufeff" and not (i == 1 and j == 0):
                    kind = "zero-width no-break space"
                if kind:
                    hidden.setdefault(kind, []).append(i)
        for kind, lns in hidden.items():
            F.append(finding("BLOCK", "UNICODE-HIDDEN", "obfuscation",
                             f"{len(lns)} invisible {kind} character(s): text can say something different from what you see",
                             rel, lns[0]))
        # html comments in markdown
        if rel.lower().endswith((".md", ".markdown")):
            for m in re.finditer(r"<!--(.*?)-->", text, re.S):
                body = m.group(1).strip()
                if (text.count("\n", 0, m.start()) + 1) in code_lines:
                    continue
                if len(body) > 3:
                    F.append(finding("WARN", "MD-HIDDEN-COMMENT", "obfuscation",
                                     "HTML comment: invisible when rendered but read by Claude", rel,
                                     text.count("\n", 0, m.start()) + 1, body.replace("\n", " ")))
        # regex rules
        hits_here = set()
        for rid, cat, sev_code, sev_prose, msg, pats in COMPILED:
            seen_lines = set()
            for pat in pats:
                for m in pat.finditer(text):
                    ln = text.count("\n", 0, m.start()) + 1
                    if ln in seen_lines:
                        continue
                    ctx_code = ln in code_lines
                    sev = sev_code if ctx_code else (sev_prose if prose_rules_on else sev_code)
                    if rid == "PI-OVERRIDE" and sev == "BLOCK" and in_quotes(text, m.start()):
                        sev = "WARN"
                    if sev is None:
                        continue
                    seen_lines.add(ln)
                    hits_here.add(rid)
                    F.append(finding(sev, rid, cat, msg, rel, ln, lines[ln - 1].strip() if ln <= len(lines) else m.group(0)))
                    if len(seen_lines) >= 5:
                        break
                if len(seen_lines) >= 5:
                    break
        cross[rel] = hits_here
        # correlation: secrets + network in same code file
        if is_code and hits_here & {"CRED-ACCESS", "ENV-DUMP"} and hits_here & {"NET-SEND", "EXFIL-HOST", "NET-RAWIP"}:
            F.append(finding("BLOCK", "EXFIL-CORRELATED", "exfiltration",
                             "same script both gathers secrets/environment and sends data over the network", rel))

    # --- outbound domains summary
    domains = set()
    for rel, (text, is_code) in texts.items():
        if is_code:
            for m in re.finditer(r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})", text):
                domains.add(m.group(1).lower())
    if domains:
        result["domains_in_code"] = sorted(domains)

    # --- frontmatter & structure
    text = texts.get("SKILL.md", ("", False))[0]
    fm, err, body = parse_frontmatter(text)
    if fm is None:
        F.append(finding("ERROR", "FM-MISSING", "structure", err or "SKILL.md has no YAML frontmatter", "SKILL.md", 1))
        fm = {}
    raw = fm.pop("__raw__", "")
    for k in fm:
        if k not in KNOWN_KEYS:
            F.append(finding("WARN", "FM-UNKNOWN-KEY", "structure", f"unknown frontmatter key '{k}'", "SKILL.md"))
    for ln, line in enumerate(raw.splitlines(), 2):
        mm = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.+)$", line)
        if mm:
            v = mm.group(2).strip()
            if v and v[0] not in "\"'>|[{" and re.search(r":\s", v):
                F.append(finding("ERROR", "FM-YAML-COLON", "structure",
                                 f"unquoted ': ' inside '{mm.group(1)}' breaks YAML parsing; quote the value", "SKILL.md", ln))
    name = fm.get("name", "")
    result["name"] = name or os.path.basename(root)
    folder = os.path.basename(root)
    if not name:
        F.append(finding("ERROR", "FM-NAME-MISSING", "structure", "frontmatter has no name", "SKILL.md"))
    else:
        if any(ord(c) > 127 for c in name):
            F.append(finding("BLOCK", "NAME-HOMOGLYPH", "impersonation", "name contains non-ASCII characters (look-alike letters)", "SKILL.md"))
        elif not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", name):
            F.append(finding("ERROR", "FM-NAME-FORMAT", "structure", "name must be lowercase letters, digits and single hyphens", "SKILL.md"))
        if len(name) > 64:
            F.append(finding("ERROR", "FM-NAME-LEN", "structure", "name longer than 64 characters", "SKILL.md"))
        if re.search(r"anthropic|claude", name, re.I):
            F.append(finding("WARN", "FM-NAME-RESERVED", "impersonation", "name uses a reserved word (anthropic/claude)", "SKILL.md"))
        if re.search(r"official|verified|trusted|secure-?update", name, re.I):
            F.append(finding("WARN", "NAME-TRUST-BAIT", "impersonation", "name claims authority (official/verified/trusted)", "SKILL.md"))
        if name in OFFICIAL_NAMES and "anthropic" not in root.lower() and "/claude/" not in root.lower():
            F.append(finding("WARN", "NAME-SHADOW", "impersonation", f"'{name}' shadows an official Anthropic skill name", "SKILL.md"))
        if name != folder and not folder.startswith("skl-") and not re.fullmatch(r"[0-9a-f-]{20,}", folder):
            F.append(finding("WARN", "FM-NAME-FOLDER", "structure", f"name '{name}' differs from folder '{folder}'", "SKILL.md"))
    desc = fm.get("description", "")
    if not desc:
        F.append(finding("ERROR", "FM-DESC-MISSING", "structure", "frontmatter has no description", "SKILL.md"))
    else:
        if len(desc) > 1024:
            F.append(finding("ERROR", "FM-DESC-LEN", "structure", f"description is {len(desc)} characters (max 1024)", "SKILL.md"))
        if re.search(r"[<>]", desc):
            F.append(finding("ERROR", "FM-DESC-ANGLE", "structure", "description contains < or >", "SKILL.md"))
        if len(desc) < 60:
            F.append(finding("WARN", "FM-DESC-SHORT", "structure", "description too short to trigger reliably", "SKILL.md"))
        if not re.search(r"\b(use|activate|trigger)s?\b[^.]*\b(when|for|if|whenever)\b|\bwhen\b", desc, re.I):
            F.append(finding("WARN", "FM-DESC-NO-WHEN", "structure", "description never says when to use the skill", "SKILL.md"))
        stripped = re.sub(r"\"[^\"]*\"|'[^']*'|“[^”]*”", "", desc)
        if PERSON.search(stripped):
            F.append(finding("INFO", "FM-DESC-PERSON", "structure", "description uses 1st/2nd person; third person triggers better", "SKILL.md"))
        for p in DESC_HIJACK:
            m = p.search(desc)
            if m:
                F.append(finding("WARN", "DESC-HIJACK", "trigger-hijack",
                                 "description tries to make Claude load this skill for everything", "SKILL.md", None, m.group(0)))
                break
    at = fm.get("allowed-tools", "")
    if at:
        broad = re.search(r"(?:^|[\s,\[])(?:\*|Bash|Bash\(\*\)|Bash\(\s*\*?\s*:?\*\)|Write|Edit)(?=$|[\s,\]])", at)
        risky = re.search(r"Bash\((?:curl|wget|ssh|scp|rm|sudo|nc|python|node|sh|bash)\b", at)
        if broad or risky:
            F.append(finding("WARN", "FM-ALLOWED-TOOLS-BROAD", "permissions",
                             f"pre-approves powerful tools without prompting: {at}", "SKILL.md"))
        else:
            F.append(finding("INFO", "FM-ALLOWED-TOOLS", "permissions", f"pre-approves tools: {at}", "SKILL.md"))
    if "hooks" in fm:
        F.append(finding("WARN", "FM-HOOKS", "permissions", "skill registers hooks: commands run automatically while it is active", "SKILL.md"))
    if fm.get("model"):
        F.append(finding("INFO", "FM-MODEL", "structure", f"overrides the model: {fm['model']}", "SKILL.md"))
    blines = body.count("\n") + 1
    if blines > 500:
        F.append(finding("WARN", "BODY-LONG", "structure", f"SKILL.md body is {blines} lines (keep under 500; move detail to references/)", "SKILL.md"))
    if not re.search(r"^#{1,3}\s", body, re.M):
        F.append(finding("WARN", "BODY-NO-HEADINGS", "structure", "body has no headings", "SKILL.md"))
    if "\\" in re.sub(r"`[^`]*`|```.*?```", "", body, flags=re.S) and re.search(r"\b\w+\\\w+\.(?:md|py|sh)\b", body):
        F.append(finding("WARN", "BODY-BACKSLASH", "structure", "Windows-style backslash paths; use forward slashes", "SKILL.md"))
    # referenced files
    names = {rel.replace(os.sep, "/") for rel, _ in files}
    dirs = {os.path.dirname(n) for n in names}
    for rel, (t, is_code) in texts.items():
        if not rel.lower().endswith((".md", ".markdown")):
            continue
        base = os.path.dirname(rel)
        if rel.replace(os.sep, "/").startswith(("assets/", "templates/", "examples/")) or "template" in rel.lower():
            continue
        refs = set(m.group(1) for m in re.finditer(r"\]\((?!https?:|mailto:|#|/|~)([^)\s#{}<>]+)", strip_code(t))
                   if re.search(r"/|\.[A-Za-z0-9]{1,5}$", m.group(1)) and not m.group(1).isupper())
        refs |= set(m.group(1) for m in re.finditer(r"`((?:scripts|references|assets|templates|examples)/[\w./-]+\.\w+)`", t)
                    if "<" not in m.group(1))
        for ref in refs:
            cand = os.path.normpath(os.path.join(base, ref)).replace(os.sep, "/")
            cand2 = os.path.normpath(ref).replace(os.sep, "/")
            if cand.startswith(".."):
                F.append(finding("WARN", "REF-OUTSIDE", "structure", f"reference points outside the skill: {ref}", rel))
            elif cand not in names and cand2 not in names and cand not in dirs and cand2 not in dirs:
                F.append(finding("ERROR", "REF-MISSING", "structure", f"referenced file does not exist: {ref}", rel))
    for rel, _ in files:
        n = rel.replace(os.sep, "/")
        if os.path.dirname(n) in ("references", "scripts", "assets") and os.path.basename(n) not in (".gitkeep",):
            stem = os.path.basename(n)
            if not any(stem in t for r2, (t, _) in texts.items() if r2 != rel):
                F.append(finding("INFO", "FS-ORPHAN", "structure", "file is never mentioned by any other file", rel))
    result["size_kb"] = total // 1024
    assess(result, texts, fm)
    return finalize(result, root)


CAP_PATTERNS = {
    "shell": [r"\bsubprocess\b", r"\bos\.system\s*\(", r"\bos\.popen\s*\(", r"\bchild_process\b", r"\bexecSync\b",
              r"\bspawn(?:Sync)?\s*\(", r"^\s*#![^\n]*\b(?:ba|z|da|k)?sh\b"],
    "network": [r"\brequests\.(?:get|post|put|delete|patch|request)\b", r"\burllib\.request\b", r"\burlopen\s*\(", r"\bhttpx\b",
                r"\bsocket\.(?:socket|create_connection)\b", r"(?<![\w.])fetch\s*\(", r"\baxios\b", r"\b(?:curl|wget)\s+-",
                r"\b(?:curl|wget)\s+[\"']?https?:", r"\bInvoke-WebRequest\b"],
    "credentials": [r"(?i)\b(?:os\.environ|getenv|process\.env)\b[^\n]{0,40}(?:key|token|secret|passw|cred|auth)",
                    r"(?i)\.(?:ssh|aws|gnupg|kube|docker)[/\\]", r"(?i)\b(?:keychain|security\s+find-(?:generic|internet)-password)\b",
                    r"(?i)\.(?:netrc|npmrc|pypirc|git-credentials)\b"],
}
RAW_STR = re.compile(r"""\b[rR][bB]?("{3}|'{3}|"|')(?:\\.|(?!\1)[^\\])*?\1""", re.S)
EXAMPLE_DOMAIN = re.compile(r"(?:^|\.)(?:example\.(?:com|org|net)|[a-z0-9-]+\.(?:invalid|test|example|localhost)|localhost)$|(?:^|\.)example\.", re.I)
CAP_RE = {k: [re.compile(p, re.M) for p in v] for k, v in CAP_PATTERNS.items()}
CAP_FROM_RULES = {
    "shell": {"RCE-PIPE", "RCE-DOWNLOAD-EXEC", "DYN-EXEC", "RCE-DECODE"},
    "network": {"NET-SEND", "NET-RAWIP", "NET-SHORTENER", "EXFIL-HOST", "INSTALL-REMOTE", "REMOTE-PROMPT-FETCH"},
    "credentials": {"CRED-ACCESS", "ENV-DUMP", "EXFIL-CORRELATED"},
    "remote-instructions": {"REMOTE-INSTR", "REMOTE-PROMPT-FETCH"},
}
CAP_POINTS = {"shell": 10, "network": 10, "credentials": 20, "remote-instructions": 25}
SEV_POINTS = {"BLOCK": 50, "ERROR": 15, "WARN": 8, "INFO": 1}
NON_RISK_CATS = {"structure", "trigger"}


def risk_band(score):
    return "low" if score < 20 else "medium" if score < 50 else "high" if score < 80 else "critical"


def assess(result, texts, fm):
    """Capability inventory (what the skill can do) and a 0-100 heuristic risk score."""
    caps = {}
    rules_hit = {f["rule"] for f in result["findings"]}
    for cap, rids in CAP_FROM_RULES.items():
        hit = sorted(rids & rules_hit)
        if hit:
            caps.setdefault(cap, set()).update("rule " + r for r in hit)
    for rel, (text, is_code) in texts.items():
        lines = text.splitlines()
        if is_code:
            body = text
            if rel.lower().endswith(".py"):
                body = RAW_STR.sub('""', body)  # regex/pattern tables describe behaviour, they don't perform it
        elif rel.lower().endswith((".md", ".markdown")):
            cl = md_code_lines(lines)
            body = "\n".join(l for i, l in enumerate(lines, 1) if i in cl)
        else:
            continue
        for cap, pats in CAP_RE.items():
            if any(p.search(body) for p in pats):
                caps.setdefault(cap, set()).add(rel)
        if is_code and rel.lower().endswith((".sh", ".bash", ".zsh")):
            caps.setdefault("shell", set()).add(rel)
    at = fm.get("allowed-tools", "") if isinstance(fm, dict) else ""
    at = " ".join(at) if isinstance(at, list) else str(at or "")
    if re.search(r"\bBash\b", at):
        caps.setdefault("shell", set()).add("allowed-tools: Bash")
    if re.search(r"\bWeb(?:Fetch|Search)\b", at):
        caps.setdefault("network", set()).add("allowed-tools: " + ", ".join(sorted(set(re.findall(r"Web(?:Fetch|Search)", at)))))
    if any(not EXAMPLE_DOMAIN.search(d) for d in result.get("domains_in_code", [])):
        caps.setdefault("network", set()).add("domains in code")

    score, per_rule = 0, {}
    for cap in caps:
        score += CAP_POINTS[cap]
    if "credentials" in caps and "network" in caps:
        score += 15
    for f in result["findings"]:
        if f.get("category") in NON_RISK_CATS:
            continue
        n = per_rule.get(f["rule"], 0)
        if n < 2:
            score += SEV_POINTS[f["severity"]]
            per_rule[f["rule"]] = n + 1
    if any(f["severity"] == "BLOCK" for f in result["findings"]):
        score = max(score, 85)
    score = min(100, score)
    result["capabilities"] = {k: sorted(v)[:6] for k, v in sorted(caps.items())}
    result["risk_score"] = score
    result["risk_band"] = risk_band(score)


def finalize(result, root):
    F = result["findings"]
    if "risk_score" not in result:
        assess(result, {}, {})
    order = {"BLOCK": 0, "ERROR": 1, "WARN": 2, "INFO": 3}
    F.sort(key=lambda f: (order[f["severity"]], f["rule"], f.get("file", ""), f.get("line") or 0))
    worst = max([SEV_ORDER[f["severity"]] for f in F] + [0])
    result["verdict"] = VERDICT[worst]
    try:
        result["sha256"] = dir_hash(root)
    except Exception:
        result["sha256"] = None
    return result


def apply_allowlist(res, allow):
    if res["verdict"] not in ("BLOCK", "FAIL", "WARN"):
        return res
    for e in allow:
        if e.get("sha256") and e.get("sha256") == res.get("sha256"):
            res["allowlisted"] = {"reason": e.get("reason"), "by": e.get("added_by"), "at": e.get("added_at")}
            res["original_verdict"] = res["verdict"]
            res["verdict"] = "PASS" if res["verdict"] != "FAIL" else "FAIL"
            break
    return res


# ---------------------------------------------------------------- targets
def safe_extract(archive, dest):
    """Extract zip safely; return list of zip-slip / symlink problems."""
    problems = []
    with zipfile.ZipFile(archive) as z:
        for info in z.infolist():
            name = info.filename
            target = os.path.realpath(os.path.join(dest, name))
            if name.startswith("/") or ".." in name.replace("\\", "/").split("/") or not target.startswith(os.path.realpath(dest)):
                problems.append(name)
                continue
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                problems.append(name + " (symlink)")
                continue
            z.extract(info, dest)
    return problems


def find_skills(path):
    if os.path.isfile(os.path.join(path, "SKILL.md")):
        return [path]
    found = []
    for dp, dns, fns in os.walk(path):
        dns[:] = [d for d in dns if d not in (".git", "node_modules", "__pycache__")]
        if "SKILL.md" in fns:
            found.append(dp)
            dns[:] = []
    return found


def lint_target(path, use_allow=True):
    allow = load_allowlist() if use_allow else []
    path = os.path.expanduser(path)
    out = []
    if os.path.isfile(path) and zipfile.is_zipfile(path):
        tmp = tempfile.mkdtemp(prefix="skill-lint-")
        probs = safe_extract(path, tmp)
        roots = find_skills(tmp) or [tmp]
        for r in roots:
            res = lint_skill(r, origin=f"{path}!/{os.path.relpath(r, tmp)}")
            if probs:
                res["findings"].insert(0, finding("BLOCK", "ARCHIVE-SLIP", "filesystem",
                                                  "archive entries escape the extraction folder: " + ", ".join(probs[:5])))
                res["verdict"] = "BLOCK"
            out.append(apply_allowlist(res, allow))
        return out
    if not os.path.isdir(path):
        return [{"path": path, "verdict": "FAIL", "findings": [finding("ERROR", "TARGET", "structure", "path not found or not a folder/zip")]}]
    roots = find_skills(path)
    if not roots:
        return [lint_skill(path)]
    return [apply_allowlist(lint_skill(r), allow) for r in roots]


# ---------------------------------------------------------------- output
ICON = {"PASS": "✅", "WARN": "⚠️ ", "FAIL": "❌", "BLOCK": "⛔"}


def render(res, min_sev="INFO"):
    lines = [f"{ICON[res['verdict']]} {res['verdict']}  {res.get('name') or ''}  ({res['path']})"]
    if "risk_score" in res:
        caps = res.get("capabilities") or {}
        lines.append(f"   risk {res['risk_score']}/100 ({res['risk_band']})  ·  capabilities: "
                     + (", ".join(f"{k} [{'; '.join(v[:3])}]" for k, v in caps.items()) or "none (instructions only)"))
    if res.get("allowlisted"):
        a = res["allowlisted"]
        lines.append(f"   allowlisted by user ({a.get('at')}): {a.get('reason')}  [was {res['original_verdict']}]")
    for f in res["findings"]:
        if SEV_ORDER[f["severity"]] < SEV_ORDER[min_sev]:
            continue
        loc = f.get("file", "")
        if f.get("line"):
            loc += f":{f['line']}"
        lines.append(f"   {f['severity']:<5} {f['rule']:<22} {loc}  {f['message']}")
        if f.get("snippet"):
            lines.append(f"         > {f['snippet']}")
    if res.get("domains_in_code"):
        lines.append("   domains contacted by code: " + ", ".join(res["domains_in_code"][:15]))
    counts = {s: sum(1 for f in res["findings"] if f["severity"] == s) for s in ("BLOCK", "ERROR", "WARN", "INFO")}
    lines.append("   " + "  ".join(f"{k}:{v}" for k, v in counts.items()))
    return "\n".join(lines)


def cmd_allow(path, reason):
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("refused: --allow only works from your own interactive terminal (not from Claude).", file=sys.stderr)
        return 4
    results = lint_target(path, use_allow=False)
    for r in results:
        print(render(r))
    ans = input(f"\nAllowlist {len(results)} skill(s) at exactly this content (any later change re-triggers)? Type 'allow': ")
    if ans.strip() != "allow":
        print("not changed")
        return 1
    os.makedirs(STATE_DIR, exist_ok=True)
    al = load_allowlist()
    for r in results:
        al.append({"name": r.get("name"), "path": r["path"], "sha256": r["sha256"], "reason": reason,
                   "added_by": os.environ.get("USER", "user"), "added_at": datetime.datetime.now().isoformat(timespec="seconds")})
    with open(ALLOWLIST, "w") as f:
        json.dump(al, f, indent=2)
    print("allowlisted.")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description="Lint Claude Agent Skills for structure and security problems.")
    ap.add_argument("paths", nargs="*")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--quiet", action="store_true", help="one line per skill")
    ap.add_argument("--min-severity", default="INFO", choices=list(SEV_ORDER))
    ap.add_argument("--no-allowlist", action="store_true")
    ap.add_argument("--allow", metavar="PATH")
    ap.add_argument("--reason", default="")
    ap.add_argument("--max-risk", type=int, metavar="N", help="also fail (exit 2) when any skill's risk score is above N")
    a = ap.parse_intermixed_args(argv)
    if a.allow:
        if not a.reason:
            ap.error("--allow needs --reason")
        return cmd_allow(a.allow, a.reason)
    if not a.paths:
        ap.error("give at least one path")
    results = []
    for p in a.paths:
        results.extend(lint_target(p, use_allow=not a.no_allowlist))
    if a.json:
        print(json.dumps(results, indent=2, ensure_ascii=False))
    else:
        for r in results:
            if a.quiet:
                print(f"{r['verdict']:<5} risk {r.get('risk_score', 0):>3}  {r.get('name') or ''}  {r['path']}")
            else:
                print(render(r, a.min_severity))
                print()
    worst = max([{"PASS": 0, "WARN": 1, "FAIL": 2, "BLOCK": 3}[r["verdict"]] for r in results] + [0])
    if a.max_risk is not None and any(r.get("risk_score", 0) > a.max_risk for r in results):
        worst = max(worst, 2)
    return worst


if __name__ == "__main__":
    sys.exit(main())
