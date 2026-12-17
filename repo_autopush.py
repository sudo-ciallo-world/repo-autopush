#!/usr/bin/env python3
"""repo-autopush: copy useful local projects into sanitized mirror repos and push them to private GitHub repos.

The original project folders are never touched. Each project is copied file by file into
<mirror_root>/<repo>, personal details are replaced, secrets are removed, gitleaks must come back
clean, and only then is the mirror committed and pushed to a private repository.
Files that are adult or otherwise personal (config `personal_markers`) never go to the owner account:
they go whole to a private repo of the same name on `personal_account`, and stray mentions are replaced.
`audit` re-checks every mirror's whole git history each day (cached by HEAD). `publish` makes one repo public,
only after the owner picked it by name in the three-day review and only if its audit is clean.

Commands:
  run [--dry-run] [--only NAME] [--force]   sync every project (the daily scheduled job), then audit
  discover                                  show which folders would be picked up automatically
  audit [--force]                           check every mirror's history; writes state/AUDIT.md
  precheck REPO                             print one mirror's history check in detail
  publish REPO [--account A]                make a repo public (only after the owner picked it)
  rebuild REPO --yes [--account A]          delete a PRIVATE repo on GitHub and recreate it clean (owner's OK)
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import traceback
from collections import Counter
from pathlib import Path

if sys.stdout is None:  # pythonw has no console
    sys.stdout = open(os.devnull, "w", encoding="utf-8")
    sys.stderr = sys.stdout

HERE = Path(__file__).resolve().parent
STATE_DIR = HERE / "state"
PRIVATE_DIR = HERE / "private"
SANITIZER_VERSION = "2"
AUDIT_VERSION = "3"
NOWIN = 0x08000000  # CREATE_NO_WINDOW; never combined with DETACHED_PROCESS

CODE_EXT = {
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".ps1", ".psm1", ".ahk", ".ah2",
    ".cs", ".go", ".rs", ".sh", ".bat", ".cmd", ".vbs", ".sql", ".lua", ".html", ".css", ".scss",
    ".md", ".toml", ".yaml", ".yml", ".svg",
}
TEXT_NAMES = {"requirements.txt", "requirements-dev.txt", ".gitignore", "dockerfile", "makefile", "license"}
JSON_NAMES = {"package.json", "jsconfig.json", "manifest.json"}
EXCL_DIRS = {
    "node_modules", ".git", ".venv", "venv", "env", "__pycache__", "dist", "build", "out", ".next",
    ".cache", "cache", "logs", "log", "data", "state", "tmp", "temp", "backups", "backup", "_backup",
    "screenshots", ".port-dashboard-logs", "coverage", ".pytest_cache", "private", "secrets", "reports",
    "results", "outputs", "runs", "artifacts", "memory", "bin", "obj", "publish",
}
EXCL_DIR_GLOBS = ["*.removed-*", "*_backup*", "*.before-*", "*.bak*", "*backup*", "*副本*"]
EXCL_FILE_NAMES = {"agents.md", "claude.md", "gemini.md", "project_memory.md", "memory.md"}
EXCL_FILE_SUBSTR = [".before-", ".bak", "backup", ".orig", ".removed", " copy", "handoff", "副本"]
# files that ARE secret stores (secrets.py, cookies.json, credentials.local.js); code that merely mentions cookies stays
EXCL_FILE_RE = re.compile(r"^(secrets?|credentials?|cookies?|passwords?|passwd|tokens?)([._-][\w-]+)*\.\w+$", re.I)
EXCL_FILE_GLOBS = ["*.min.js", ".env*", "task-*.md",
                   # personal outputs that sit next to code: answer sheets, to-do lists, overviews, reviews, reports
                   "*答题*", "*清单*", "*总览*", "*复盘*", "*报告*", "*report*.html"]
SECRET_KEY_RE = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASS|COOKIE|AUTH", re.I)

EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)+(?:com|net|org|de|io|me|edu|cn|jp|co|uk|info|dev|ai|app|xyz|top|cc|ru|fr|eu|us|biz|so|sh|gg|tv)\b",
    re.I,
)
ALLOW_EMAIL_DOMAINS = ("example.com", "example.org", "example.net", "users.noreply.github.com")
ALLOW_EMAILS = {"noreply@anthropic.com", "git@github.com", "noreply@github.com", "user@example.com"}
TAILNET_HOST = "host.tailnet.ts.net"
CGNAT_IP = "100.64.0.1"
PHONE_PLACEHOLDER = "+00 000 0000000"


def now() -> dt.datetime:
    return dt.datetime.now().astimezone()


def stamp_text(t: dt.datetime | None = None) -> str:
    return (t or now()).strftime("%Y-%m-%d %H:%M:%S")


def load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default


CFG = load_json(HERE / "config.json", {})
MIRROR_ROOT = Path(CFG.get("mirror_root", "F:/work/repo-mirrors"))
STAGING_ROOT = MIRROR_ROOT / "_staging"
LOG_PATH = STATE_DIR / "autopush.log"


def log(msg: str) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    try:
        if LOG_PATH.exists() and LOG_PATH.stat().st_size > 2 * 1024 * 1024:
            LOG_PATH.replace(LOG_PATH.with_suffix(".log.1"))
    except OSError:
        pass
    line = f"{stamp_text()} {msg}"
    with LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(line + "\n")
    print(line)


def run(args: list[str], cwd: Path | None = None, env: dict | None = None, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(
        args, cwd=str(cwd) if cwd else None, env=env, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=timeout, creationflags=NOWIN,
        stdin=subprocess.DEVNULL,
    )


GIT = shutil.which("git") or "C:/Program Files/Git/cmd/git.exe"
OWNER = CFG.get("owner", "")
PERSONAL_ACCT = CFG.get("personal_account") or ""
PERSONAL_RX = re.compile(CFG["personal_markers"], re.I) if CFG.get("personal_markers") and PERSONAL_ACCT else None
PERSONAL_PLACEHOLDER = CFG.get("personal_placeholder", "blockedsite")
USERSCRIPT_META = re.compile(r"==UserScript==(.*?)==/UserScript==", re.S)
_ENVS: dict[str, dict] = {}


def account_cfg(acct: str | None = None) -> dict:
    acct = acct or OWNER
    a = dict(CFG.get("accounts", {}).get(acct, {}))
    a.setdefault("author_name", CFG.get("author_name", acct) if acct == OWNER else acct)
    a.setdefault("author_email", CFG.get("author_email", "user@example.com") if acct == OWNER
                 else f"{acct}@users.noreply.github.com")
    return a


def acct_env(acct: str | None = None) -> dict:
    """git/gh environment for one GitHub account: its own gh config dir and commit identity."""
    acct = acct or OWNER
    if acct not in _ENVS:
        a = account_cfg(acct)
        env = dict(os.environ)
        env.update({
            "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never", "GH_PROMPT_DISABLED": "1",
            "GIT_AUTHOR_NAME": a["author_name"], "GIT_AUTHOR_EMAIL": a["author_email"],
            "GIT_COMMITTER_NAME": a["author_name"], "GIT_COMMITTER_EMAIL": a["author_email"],
        })
        if a.get("gh_config_dir"):
            env["GH_CONFIG_DIR"] = a["gh_config_dir"]
        _ENVS[acct] = env
    return _ENVS[acct]


GIT_ENV = acct_env()


def mirror_dir(repo: str, acct: str | None = None) -> Path:
    acct = acct or OWNER
    return MIRROR_ROOT / repo if acct == OWNER else MIRROR_ROOT / f"_{acct}" / repo


def git(args: list[str], cwd: Path, check: bool = True, timeout: int = 600, acct: str | None = None) -> subprocess.CompletedProcess:
    r = run([GIT, *args], cwd=cwd, env=acct_env(acct), timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:2])} failed: {(r.stderr or r.stdout).strip()[:300]}")
    return r


# ---------------------------------------------------------------- file selection

def norm_path(p: str | Path) -> str:
    return os.path.normcase(os.path.abspath(str(p)))


def pattern_match(rel: str, pat: str) -> bool:
    """'dir/' = folder prefix, 'root:glob' = top-level file, anything else = glob on the whole relative path."""
    if pat.endswith("/"):
        return rel.startswith(pat)
    if pat.startswith("root:"):
        return "/" not in rel and fnmatch.fnmatch(rel.lower(), pat[5:].lower())
    return fnmatch.fnmatch(rel.lower(), pat.lower())


def dir_may_hold_includes(rel_dir: str, includes: list[str]) -> bool:
    prefix = rel_dir + "/"
    for pat in includes:
        if pat.endswith("/"):
            if prefix.startswith(pat) or pat.startswith(prefix):
                return True
        elif not pat.startswith("root:"):
            return True
    return False


def file_allowed(name: str) -> bool:
    nl = name.lower()
    if nl in EXCL_FILE_NAMES or any(s in nl for s in EXCL_FILE_SUBSTR) or EXCL_FILE_RE.search(nl):
        return False
    if any(fnmatch.fnmatch(nl, g) for g in EXCL_FILE_GLOBS):
        return False
    if nl in TEXT_NAMES or nl in JSON_NAMES:
        return True
    ext = os.path.splitext(nl)[1]
    if ext == ".json":
        return nl.startswith("tsconfig") or nl.endswith(".schema.json")
    return ext in CODE_EXT


def is_link(path: str) -> bool:
    try:
        return os.path.islink(path) or (hasattr(os.path, "isjunction") and os.path.isjunction(path))
    except OSError:
        return True


def walk_project(root: Path, proj: dict, limit: int = 20000) -> tuple[list[tuple[str, str, int, int]], list[str]]:
    """Return (files, env_files). files = (relpath, abspath, size, mtime_ns)."""
    includes = proj.get("include") or []
    excludes = proj.get("exclude") or []
    max_bytes = int(CFG.get("max_file_kb", 300)) * 1024
    files: list[tuple[str, str, int, int]] = []
    envs: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root).replace("\\", "/")
        rel_dir = "" if rel_dir == "." else rel_dir
        keep = []
        for d in dirnames:
            dl = d.lower()
            rel = f"{rel_dir}/{d}" if rel_dir else d
            if dl in EXCL_DIRS or (d.startswith(".") and dl != ".github"):
                continue
            if any(fnmatch.fnmatch(dl, g) for g in EXCL_DIR_GLOBS):
                continue
            if any(pattern_match(rel + "/", p) for p in excludes if p.endswith("/")):
                continue
            if includes and not dir_may_hold_includes(rel, includes):
                continue
            if is_link(os.path.join(dirpath, d)):
                continue
            keep.append(d)
        dirnames[:] = keep
        for name in filenames:
            rel = f"{rel_dir}/{name}" if rel_dir else name
            full = os.path.join(dirpath, name)
            if name.lower().startswith(".env"):
                envs.append(full)
                continue
            if not file_allowed(name):
                continue
            if includes and not any(pattern_match(rel, p) for p in includes):
                continue
            if any(pattern_match(rel, p) for p in excludes):
                continue
            try:
                st = os.stat(full)
            except OSError:
                continue
            if st.st_size > max_bytes or st.st_size == 0:
                continue
            files.append((rel, full, st.st_size, st.st_mtime_ns))
            if len(files) >= limit:
                return files, envs
    files.sort()
    return files, envs


# ---------------------------------------------------------------- sanitizing

def _case_like(src: str, word: str) -> str:
    if src.isupper():
        return word.upper()
    if src[:1].isupper():
        return word[:1].upper() + word[1:]
    return word


def _email_ok(addr: str) -> bool:
    a = addr.lower()
    return a in ALLOW_EMAILS or a.split("@", 1)[1].endswith(ALLOW_EMAIL_DOMAINS)


class Sanitizer:
    """Generic rules live here; anything personal (names, user folder, health words) comes from private/pii.json."""

    def __init__(self, pii: dict, secrets: list[str], extra: list[tuple[str, re.Pattern, object]] | None = None):
        rules: list[tuple[str, re.Pattern, object]] = []
        if secrets:
            pat = "|".join(re.escape(s) for s in sorted(set(secrets), key=len, reverse=True))
            rules.append(("secret", re.compile(pat), "REDACTED"))
        rules.append(("email", EMAIL_RE, lambda m: m.group(0) if _email_ok(m.group(0)) else "user@example.com"))
        terms = pii.get("terms", {})
        for term in sorted(terms, key=len, reverse=True):
            rules.append(("pii", re.compile(re.escape(term), re.I), terms[term]))
        for p in pii.get("patterns", []):
            rx = re.compile(p["regex"], re.I if "i" in p.get("flags", "") else 0)
            if p.get("keep_case"):
                rules.append((p["key"], rx, lambda m, w=p["repl"]: _case_like(m.group(0), w)))
            else:
                rules.append((p["key"], rx, p["repl"]))
        rules.append(("tailnet", re.compile(r"\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.ts\.net\b"), TAILNET_HOST))
        rules.append(("cgnat", re.compile(r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b"), CGNAT_IP))
        rules.append(("phone", re.compile(r"\+49[\s-]?1[5-7]\d(?:[\s-]?\d){7,9}|\+86[\s-]?1[3-9]\d(?:[\s-]?\d){8}"), PHONE_PLACEHOLDER))
        rules += extra or []
        self.rules = rules

    def apply(self, text: str, counts: Counter) -> str:
        for key, rx, repl in self.rules:
            def sub(m, repl=repl, key=key):
                new = repl(m) if callable(repl) else repl
                if new != m.group(0):
                    counts[key] += 1
                return new
            text = rx.sub(sub, text)
        return text

    def leaks(self, text: str) -> list[str]:
        """Rule names that still match after sanitizing (placeholders and allowed addresses excepted)."""
        found = []
        for key, rx, repl in self.rules:
            for m in rx.finditer(text):
                s = m.group(0)
                if (repl(m) if callable(repl) else repl) == s:
                    continue
                found.append(key)
                break
        return found


def owner_sanitizer(pii: dict, secrets: list[str]) -> Sanitizer:
    """Sanitizer for repos on the owner account: adult/personal site names become a neutral placeholder."""
    extra = [("personal", PERSONAL_RX, PERSONAL_PLACEHOLDER)] if PERSONAL_RX else []
    return Sanitizer(pii, secrets, extra)


def personal_sanitizer(pii: dict, secrets: list[str]) -> Sanitizer:
    """Sanitizer for the personal account's repos: the owner account's name must not show up there."""
    extra = [("owner-link", re.compile(re.escape(OWNER), re.I), "repo-owner")] if OWNER else []
    return Sanitizer(pii, secrets, extra)


def is_personal_file(rel: str, text: str, proj: dict) -> bool:
    if not PERSONAL_RX:
        return False
    if PERSONAL_RX.search(rel) or any(pattern_match(rel, g) for g in proj.get("personal_files", [])):
        return True
    m = USERSCRIPT_META.search(text[:8000])
    if m and PERSONAL_RX.search(m.group(1)):
        return True
    # a file that is mostly about such a site (tests, helpers) would be a page of placeholders: move it whole
    return len(PERSONAL_RX.findall(text)) >= int(CFG.get("personal_min_hits", 8))


def split_md_personal(text: str) -> tuple[str, str]:
    """Move markdown sections whose heading matches the personal markers out; return (kept, moved)."""
    if not PERSONAL_RX:
        return text, ""
    keep: list[str] = []
    moved: list[str] = []
    cur, level, fence = keep, 0, False
    for line in text.splitlines(keepends=True):
        if line.lstrip().startswith(("```", "~~~")):
            fence = not fence
        m = None if fence else re.match(r"(#{1,6})\s", line)
        if m:
            lv = len(m.group(1))
            if cur is moved and lv > level:
                pass  # subsection of a moved section
            elif PERSONAL_RX.search(line):
                cur, level = moved, lv
            else:
                cur, level = keep, 0
        cur.append(line)
    return "".join(keep), "".join(moved)


def decode(b: bytes) -> tuple[str | None, str | None]:
    if b.startswith(b"\xef\xbb\xbf"):
        try:
            return b[3:].decode("utf-8"), "utf-8-sig"
        except UnicodeDecodeError:
            return None, None
    if b.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return b.decode("utf-16"), "utf-16"
        except UnicodeDecodeError:
            return None, None
    if b"\x00" in b:
        return None, None
    for enc in ("utf-8", "gb18030"):
        try:
            return b.decode(enc), enc
        except UnicodeDecodeError:
            pass
    return None, None


def encode(text: str, enc: str) -> bytes:
    if enc == "utf-8-sig":
        return b"\xef\xbb\xbf" + text.encode("utf-8")
    return text.encode(enc)


def persistent_env() -> dict[str, str]:
    if os.name != "nt":
        return dict(os.environ)
    import winreg
    out: dict[str, str] = {}
    for root, sub in ((winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
                      (winreg.HKEY_CURRENT_USER, "Environment")):
        try:
            with winreg.OpenKey(root, sub) as key:
                i = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(key, i)
                    except OSError:
                        break
                    if isinstance(val, str):
                        out[name] = val
                    i += 1
        except OSError:
            continue
    return out


def collect_secrets(env_files: list[str]) -> list[str]:
    vals: set[str] = set()
    # persistent user+machine variables only: the same set whether the run comes from the
    # scheduled task or an agent shell, so the change marker does not flip between the two
    for k, v in persistent_env().items():
        if SECRET_KEY_RE.search(k) and v and len(v.strip()) >= 12 and ";" not in v:
            vals.add(v.strip())
    for path in env_files:
        try:
            text, _ = decode(Path(path).read_bytes())
        except OSError:
            continue
        for line in (text or "").splitlines():
            if "=" not in line or line.lstrip().startswith("#"):
                continue
            k, v = line.split("=", 1)
            v = v.strip().strip('"').strip("'")
            if SECRET_KEY_RE.search(k) and len(v) >= 12:
                vals.add(v)
    return sorted(vals)


def repo_name_for(folder: str) -> str:
    mapped = CFG.get("repo_names", {}).get(folder)
    if mapped:
        return mapped
    name = Sanitizer(load_json(PRIVATE_DIR / "pii.json", {}), []).apply(folder, Counter()).lower()
    name = re.sub(r"[^a-z0-9._-]+", "-", name).strip("-._")
    return name if len(name) >= 3 else ""


# ---------------------------------------------------------------- discovery

def git_origin(folder: Path) -> str | None:
    cfg = folder / ".git" / "config"
    if not cfg.is_file():
        return None
    text = cfg.read_text(encoding="utf-8", errors="replace")
    m = re.search(r'\[remote "origin"\][^\[]*?url\s*=\s*(\S+)', text)
    return m.group(1) if m else ""


def discover(state: dict) -> tuple[list[dict], list[dict], list[dict]]:
    """Return (projects, skipped, candidates)."""
    explicit = {norm_path(p["path"]) for p in CFG.get("projects", [])}
    rules = CFG.get("auto_rules", {})
    min_files = rules.get("min_code_files", 5)
    min_days = rules.get("min_active_days", 3)
    max_idle = rules.get("max_idle_days", 60)
    excl = [p.lower() for p in CFG.get("exclude_names", [])]
    known = {v.get("path_norm"): k for k, v in state.get("projects", {}).items() if v.get("auto") and v.get("pushed_sha")}
    owner = CFG.get("owner", "")
    found, skipped, candidates = [], [], []
    for root in CFG.get("auto_roots", []):
        rp = Path(root)
        if not rp.is_dir():
            continue
        for child in sorted(rp.iterdir()):
            if not child.is_dir() or is_link(str(child)):
                continue
            name = child.name
            if norm_path(child) in explicit:
                continue
            if any(fnmatch.fnmatch(name.lower(), pat) for pat in excl):
                skipped.append({"name": name, "why": "排除名单"})
                continue
            origin = git_origin(child)
            if origin and owner.lower() not in origin.lower():
                skipped.append({"name": name, "why": "别人的仓库（origin 不是自己）"})
                continue
            files, _ = walk_project(child, {}, limit=5000)
            days = {dt.date.fromtimestamp(f[3] / 1e9) for f in files}
            last = max((f[3] for f in files), default=0) / 1e9
            idle = (time.time() - last) / 86400 if last else 9999
            was_pushed = norm_path(child) in known
            if not was_pushed and (len(files) < min_files or len(days) < min_days or idle > max_idle):
                skipped.append({"name": name, "why": f"代码文件 {len(files)}，活跃 {len(days)} 天，{int(idle)} 天没改"})
                continue
            repo = repo_name_for(name)
            if not repo:
                candidates.append({"name": name, "path": str(child), "why": "需要英文仓库名（写进 config.json 的 repo_names）"})
                continue
            found.append({"name": repo, "path": str(child), "auto": True, "folder": name,
                          "metrics": {"files": len(files), "days": len(days), "idle_days": int(idle)}})
    names = [p["name"] for p in CFG.get("projects", [])]
    deduped = []
    for p in found:
        if p["name"] in names:
            candidates.append({"name": p["folder"], "path": p["path"], "why": f"仓库名 {p['name']} 已被占用"})
            continue
        names.append(p["name"])
        deduped.append(p)
    return deduped, skipped, candidates


# ---------------------------------------------------------------- per-project sync

def gitleaks_scan(target: Path, report: Path) -> list[dict]:
    report.parent.mkdir(parents=True, exist_ok=True)
    r = run([CFG["gitleaks"], "dir", str(target), "--report-format", "json", "--report-path", str(report),
             "--no-banner", "--exit-code", "0", "--log-level", "error"], timeout=900)
    if r.returncode != 0:
        raise RuntimeError(f"gitleaks failed: {(r.stderr or r.stdout).strip()[:300]}")
    try:
        data = json.loads(report.read_text(encoding="utf-8") or "[]")
    finally:
        report.unlink(missing_ok=True)
    return data or []


def finding_path(target: Path, f: dict) -> Path:
    p = Path(f.get("File", ""))
    return p if p.is_absolute() else target / p


def redact_findings(target: Path, findings: list[dict]) -> int:
    n = 0
    by_file: dict[Path, set[str]] = {}
    for f in findings:
        secret = f.get("Secret") or ""
        if len(secret) >= 6:
            by_file.setdefault(finding_path(target, f), set()).add(secret)
    for path, secrets in by_file.items():
        try:
            text, enc = decode(path.read_bytes())
        except OSError:
            continue
        if text is None:
            continue
        for s in sorted(secrets, key=len, reverse=True):
            c = text.count(s)
            if c:
                text = text.replace(s, "REDACTED")
                n += c
        path.write_bytes(encode(text, enc))
    return n


def build_staging(files, san: Sanitizer, staging: Path, proj: dict | None = None,
                  san_p: Sanitizer | None = None, staging_p: Path | None = None) -> dict:
    """Write sanitized copies to staging; personal files (and moved markdown sections) go to staging_p."""
    proj = proj or {}
    for d in (staging, staging_p):
        if d and d.exists():
            shutil.rmtree(d)
    staging.mkdir(parents=True)
    counts: Counter = Counter()
    used: dict[str, set[str]] = {"main": set(), "personal": set()}
    leaks: list[tuple[str, str]] = []
    moved_md: list[str] = []
    skipped = bundled = written = written_p = 0

    def put(tree: str, rel: str, text: str, enc: str, sz: Sanitizer, root: Path) -> None:
        clean = sz.apply(text, counts)
        new_rel = "/".join(sz.apply(part, counts) for part in rel.split("/"))
        base, i = new_rel, 2
        while new_rel.lower() in used[tree]:
            stem, ext = os.path.splitext(base)
            new_rel, i = f"{stem}-{i}{ext}", i + 1
        used[tree].add(new_rel.lower())
        for key in sz.leaks(clean) + sz.leaks(new_rel):
            leaks.append((("[personal] " if tree == "personal" else "") + new_rel, key))
        out = root / new_rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(encode(clean, enc))

    for rel, full, _size, _mt in files:
        try:
            raw = Path(full).read_bytes()
        except OSError:
            skipped += 1
            continue
        text, enc = decode(raw)
        if text is None:
            skipped += 1
            continue
        if max((len(line) for line in text.splitlines()), default=0) > 3000 and not rel.lower().endswith(".md"):
            bundled += 1  # minified/bundled output, not source
            continue
        if san_p is not None and staging_p is not None and is_personal_file(rel, text, proj):
            put("personal", rel, text, enc, san_p, staging_p)
            written_p += 1
            continue
        if san_p is not None and rel.lower().endswith(".md"):
            text, moved = split_md_personal(text)
            if moved:
                moved_md.append(f"<!-- from {rel} -->\n\n{moved.rstrip()}\n")
        put("main", rel, text, enc, san, staging)
        written += 1
    if moved_md and san_p is not None and staging_p is not None:
        put("personal", "NOTES.md", "\n".join(moved_md), "utf-8", san_p, staging_p)
        written_p += 1
    return {"written": written, "personal_written": written_p, "undecodable": skipped, "bundled": bundled,
            "counts": dict(counts), "leaks": leaks}


def sync_tree(src: Path, dst: Path) -> None:
    want = {p.relative_to(src).as_posix() for p in src.rglob("*") if p.is_file()}
    for p in list(dst.rglob("*")):
        rel = p.relative_to(dst).as_posix()
        if rel == ".git" or rel.startswith(".git/"):
            continue
        if p.is_file() and rel not in want:
            p.unlink()
    for rel in want:
        s, d = src / rel, dst / rel
        data = s.read_bytes()
        if d.is_file() and d.read_bytes() == data:
            continue
        d.parent.mkdir(parents=True, exist_ok=True)
        d.write_bytes(data)
    for p in sorted((p for p in dst.rglob("*") if p.is_dir() and ".git" not in p.relative_to(dst).parts),
                    key=lambda x: len(x.parts), reverse=True):
        try:
            p.rmdir()
        except OSError:
            pass


def ensure_mirror(repo: str, acct: str | None = None) -> Path:
    acct = acct or OWNER
    d = mirror_dir(repo, acct)
    if not (d / ".git").is_dir():
        d.mkdir(parents=True, exist_ok=True)
        git(["init", "-b", "main"], d, acct=acct)
        git(["remote", "add", "origin", f"https://github.com/{acct}/{repo}.git"], d, acct=acct)
    ensure_mirror_config(d, acct)
    git(["config", "--local", "core.autocrlf", "false"], d, acct=acct)
    git(["config", "--local", "core.quotepath", "false"], d, acct=acct)
    return d


def ensure_remote(repo: str, acct: str | None = None) -> dict:
    acct = acct or OWNER
    full = f"{acct}/{repo}"
    env = acct_env(acct)
    r = run([CFG["gh"], "repo", "view", full, "--json", "visibility,url"], env=env, timeout=120)
    if r.returncode == 0:
        return json.loads(r.stdout)
    err = (r.stderr or "").lower()
    if "could not resolve" not in err and "not found" not in err:
        raise RuntimeError(f"gh repo view failed: {r.stderr.strip()[:300]}")
    r = run([CFG["gh"], "repo", "create", full, "--private", "--description", "Sanitized mirror, synced automatically"],
            env=env, timeout=120)
    if r.returncode != 0:
        raise RuntimeError(f"gh repo create failed: {r.stderr.strip()[:300]}")
    return {"visibility": "PRIVATE", "url": f"https://github.com/{full}", "created": True}


def fresh_history_if_recreated(repo: str, info: dict, acct: str | None = None) -> None:
    """A repo that had to be created again on GitHub (deleted there to drop old history)
    must never get the old local history pushed back: start the mirror's history over."""
    d = mirror_dir(repo, acct or OWNER)
    if info.get("created") and git(["rev-parse", "-q", "--verify", "HEAD"], d, check=False, acct=acct).returncode == 0:
        shutil.rmtree(d / ".git", onerror=_rm_readonly)
        ensure_mirror(repo, acct)
        log(f"{acct or OWNER}/{repo}: repo was missing on GitHub, local history dropped before pushing")


def commit_and_push(mirror: Path, prev: dict, acct: str | None = None) -> tuple[str, bool]:
    git(["add", "-A"], mirror, acct=acct)
    st = git(["status", "--porcelain"], mirror, acct=acct).stdout.splitlines()
    committed = False
    if st:
        names = [line[3:] for line in st[:20]]
        more = f"\n... and {len(st) - 20} more" if len(st) > 20 else ""
        msg = f"sync: {len(st)} files\n\n" + "\n".join(names) + more
        git(["commit", "-q", "-m", msg], mirror, acct=acct)
        committed = True
    head = git(["rev-parse", "HEAD"], mirror, check=False, acct=acct).stdout.strip()
    if head and head != prev.get("pushed_sha"):
        r = git(["push", "-u", "origin", "main"], mirror, check=False, timeout=900, acct=acct)
        if r.returncode != 0:
            raise RuntimeError(f"push failed: {(r.stderr or r.stdout).strip()[:300]}")
    return head, committed


def project_marker(files, extra: str) -> str:
    h = hashlib.sha1()
    for rel, _full, size, mt in files:
        h.update(f"{rel}\0{size}\0{mt}\n".encode("utf-8", "surrogatepass"))
    h.update(extra.encode())
    return h.hexdigest()


def sync_project(proj: dict, files, san: Sanitizer, salt: str, state: dict, dry: bool, force: bool,
                 san_p: Sanitizer | None = None) -> dict:
    name = proj["name"]
    prev = state.get("projects", {}).get(name, {})
    rec = {"path": proj["path"], "path_norm": norm_path(proj["path"]), "auto": bool(proj.get("auto")),
           "files": len(files), "last_seen": stamp_text()}
    for k in ("pushed_sha", "last_push", "url", "visibility", "first_push", "marker", "counts", "personal"):
        if k in prev:
            rec[k] = prev[k]
    marker = project_marker(files, salt + json.dumps(proj, sort_keys=True))
    if not files:
        rec["status"] = "空：没有可上传的文件"
        return rec
    if marker == prev.get("marker") and prev.get("pushed_sha") and not force and not dry:
        rec["status"] = "没变"
        return rec
    staging = STAGING_ROOT / name
    staging_p = STAGING_ROOT / f"_{PERSONAL_ACCT}-{name}" if san_p is not None else None
    try:
        built = build_staging(files, san, staging, proj, san_p, staging_p)
        rec["counts"] = built["counts"]
        rec["personal_written"] = built["personal_written"]
        rec["written"] = built["written"]
        rec["undecodable"] = built["undecodable"]
        rec["bundled"] = built["bundled"]
        if built["leaks"]:
            rec["status"] = "拦住：脱敏后仍有残留"
            rec["blocked"] = sorted({f"{k} @ {f}" for f, k in built["leaks"]})[:20]
            return rec
        report = STAGING_ROOT / f"_gitleaks-{name}.json"
        trees = [("", staging)]
        if staging_p is not None and staging_p.is_dir():
            trees.append(("[personal] ", staging_p))
        for tag, tree in trees:
            findings = gitleaks_scan(tree, report)
            if tag == "":
                rec["gitleaks_first"] = len(findings)
            if findings:
                rec["gitleaks_redacted"] = rec.get("gitleaks_redacted", 0) + redact_findings(tree, findings)
                findings = gitleaks_scan(tree, report)
                if findings:
                    rec["status"] = "拦住：gitleaks 仍报密钥"
                    rec["blocked"] = sorted({f"{tag}{f.get('RuleID')} @ {finding_path(tree, f).relative_to(tree).as_posix()}:{f.get('StartLine')}"
                                             for f in findings})[:20]
                    return rec
        if dry:
            rec["status"] = "试跑通过（没推）"
            return rec
        mirror = ensure_mirror(name)
        sync_tree(staging, mirror)
        info = ensure_remote(name)
        fresh_history_if_recreated(name, info)
        head, committed = commit_and_push(mirror, prev)
        prev_p = prev.get("personal") or {}
        if staging_p is not None and (staging_p.is_dir() or prev_p.get("pushed_sha")):
            repo_p = CFG.get("personal_repo_names", {}).get(name, name)
            staging_p.mkdir(parents=True, exist_ok=True)
            mirror_p = ensure_mirror(repo_p, PERSONAL_ACCT)
            sync_tree(staging_p, mirror_p)
            info_p = ensure_remote(repo_p, PERSONAL_ACCT)
            fresh_history_if_recreated(repo_p, info_p, PERSONAL_ACCT)
            head_p, committed_p = commit_and_push(mirror_p, prev_p, PERSONAL_ACCT)
            rec["personal"] = {"repo": repo_p, "account": PERSONAL_ACCT, "files": built["personal_written"],
                               "pushed_sha": head_p, "url": info_p.get("url"), "visibility": info_p.get("visibility"),
                               "last_push": stamp_text() if committed_p or head_p != prev_p.get("pushed_sha") else prev_p.get("last_push")}
        rec.update({"marker": marker, "pushed_sha": head, "url": info.get("url"), "visibility": info.get("visibility")})
        if committed or head != prev.get("pushed_sha"):
            rec["last_push"] = stamp_text()
            rec.setdefault("first_push", rec["last_push"])
            rec["status"] = "已推送" + ("（新建仓库）" if info.get("created") else "")
        else:
            rec["status"] = "内容没变"
        return rec
    finally:
        if not dry:
            for d in (staging, staging_p):
                if d is not None and d.exists():
                    shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------- proof timestamps

# console python (not pythonw) so the client's output can be captured; CREATE_NO_WINDOW keeps it hidden
OTS = [os.path.join(os.path.dirname(sys.executable), "python.exe"), str(HERE / "ots_wrapper.py")]


def stamp_heads(state: dict) -> str:
    ts = MIRROR_ROOT / "_timestamps"
    man_dir = ts / "manifests"
    man_dir.mkdir(parents=True, exist_ok=True)
    heads = sorted((n, p["pushed_sha"]) for n, p in state.get("projects", {}).items() if p.get("pushed_sha"))
    if not heads:
        return "没有可盖时间戳的仓库"
    body = "# repo HEAD commit of each sanitized mirror (github.com/%s/<repo>)\n" % CFG["owner"]
    body += "".join(f"{n} {sha}\n" for n, sha in heads)
    existing = sorted(man_dir.glob("*.txt"))
    latest = existing[-1].read_text(encoding="utf-8") if existing else ""
    msg = "清单没变，不重复盖章"
    if body != latest:
        today = man_dir / f"{dt.date.today().isoformat()}.txt"
        today.write_text(body, encoding="utf-8", newline="\n")
        ots_file = today.with_suffix(".txt.ots")
        ots_file.unlink(missing_ok=True)
        r = run(OTS + ["stamp", str(today)], timeout=180)
        msg = "已盖章" if r.returncode == 0 else f"盖章失败（下次重试）：{(r.stderr or r.stdout).strip()[:150]}"
        if r.returncode != 0:
            today.unlink(missing_ok=True)
    for o in sorted(man_dir.glob("*.ots"))[-30:]:
        run(OTS + ["upgrade", str(o)], timeout=120)
    if not (ts / ".git").is_dir():
        git(["init", "-b", "main"], ts)
        git(["remote", "add", "origin", f"https://github.com/{CFG['owner']}/work-timestamps.git"], ts)
    readme = ts / "README.md"
    if not readme.exists():
        readme.write_text(
            "# work-timestamps\n\nEach file in `manifests/` lists the HEAD commit of every sanitized project mirror on that day.\n"
            "The matching `.ots` file is an OpenTimestamps proof anchored in Bitcoin, so anyone can check that\n"
            "these commits existed no later than that date: `ots verify manifests/<date>.txt.ots`.\n",
            encoding="utf-8", newline="\n")
    state.setdefault("projects", {})
    ensure_mirror_config(ts)
    info = ensure_remote("work-timestamps")
    prev = state.setdefault("timestamps", {})
    head, _ = commit_and_push(ts, prev)
    prev.update({"pushed_sha": head, "url": info.get("url"), "visibility": info.get("visibility"), "last": stamp_text()})
    return msg


def ensure_mirror_config(d: Path, acct: str | None = None) -> None:
    a = account_cfg(acct)
    git(["config", "--local", "user.name", a["author_name"]], d, acct=acct)
    git(["config", "--local", "user.email", a["author_email"]], d, acct=acct)
    git(["config", "--local", "--replace-all", "credential.helper", ""], d, acct=acct)
    git(["config", "--local", "--add", "credential.helper", f"!'{CFG['gh']}' auth git-credential"], d, acct=acct)

# ---------------------------------------------------------------- audit / publish

AUDIT_PATH = STATE_DIR / "audit.json"


def mirror_list(state: dict) -> list[dict]:
    out = []
    for n, p in sorted(state.get("projects", {}).items()):
        if p.get("pushed_sha"):
            out.append({"key": f"{OWNER}/{n}", "repo": n, "account": OWNER, "dir": mirror_dir(n), "personal": False,
                        "project": n, "visibility": p.get("visibility")})
        pp = p.get("personal") or {}
        if pp.get("pushed_sha"):
            out.append({"key": f"{pp['account']}/{pp['repo']}", "repo": pp["repo"], "account": pp["account"],
                        "dir": mirror_dir(pp["repo"], pp["account"]), "personal": True, "project": n,
                        "visibility": pp.get("visibility")})
    ts = state.get("timestamps", {})
    if ts.get("pushed_sha"):
        out.append({"key": f"{OWNER}/work-timestamps", "repo": "work-timestamps", "account": OWNER,
                    "dir": MIRROR_ROOT / "_timestamps", "personal": False, "project": "", "visibility": ts.get("visibility")})
    return out


def live_visibility() -> dict[str, str]:
    """owner/repo -> PUBLIC/PRIVATE as GitHub reports it now (one call per account)."""
    vis: dict[str, str] = {}
    for acct in {OWNER, PERSONAL_ACCT} - {""}:
        r = run([CFG["gh"], "repo", "list", acct, "--limit", "500", "--json", "name,visibility"], env=acct_env(acct), timeout=120)
        if r.returncode == 0:
            for item in json.loads(r.stdout or "[]"):
                vis[f"{acct}/{item['name']}"] = item["visibility"]
    return vis


def readme_line(d: Path) -> str:
    for name in ("README.md", "readme.md"):
        f = d / name
        if f.is_file():
            for line in f.read_text(encoding="utf-8", errors="replace").splitlines():
                t = line.strip().lstrip("#").strip()
                if t and not t.startswith(("<", "!", "[", "```", "|")):
                    return t[:90]
    return ""


def audit_one(m: dict, san_owner: Sanitizer, san_p: Sanitizer) -> dict:
    d = m["dir"]
    acct = m["account"]
    head = git(["rev-parse", "HEAD"], d, check=False, acct=acct).stdout.strip()
    report = STAGING_ROOT / f"_audit-{m['account']}-{m['repo']}.json"
    report.parent.mkdir(parents=True, exist_ok=True)
    r = run([CFG["gitleaks"], "git", str(d), "--report-format", "json", "--report-path", str(report),
             "--no-banner", "--exit-code", "0", "--redact", "--log-level", "error"], timeout=900)
    try:
        findings = json.loads(report.read_text(encoding="utf-8") or "[]") if report.exists() else []
    finally:
        report.unlink(missing_ok=True)
    history = git(["log", "-p", "--all", "--no-color", "--format=%H%n%B"], d, timeout=900, acct=acct).stdout
    sz = san_p if m["personal"] else san_owner
    leak_keys = sorted(set(sz.leaks(history)) - {"personal"})  # site names are counted on their own line below
    markers = 0 if m["personal"] or not PERSONAL_RX else len(PERSONAL_RX.findall(history))
    problems = []
    if r.returncode != 0:
        problems.append(f"gitleaks 没跑成：{(r.stderr or r.stdout).strip()[:120]}")
    if findings:
        problems.append(f"gitleaks 在历史里报 {len(findings)} 处：" + "，".join(
            sorted({f"{f.get('RuleID')} @ {f.get('File')}" for f in findings})[:3]))
    if leak_keys:
        problems.append("历史里还有没脱敏的：" + "、".join(leak_keys))
    if markers:
        problems.append(f"历史里有成人/私人站名 {markers} 处（只能删库重建：squash 不够，GitHub 凭提交号仍能打开旧提交；私有时跑 rebuild，要你同意）")
    commits = git(["rev-list", "--all", "--count"], d, check=False, acct=acct).stdout.strip()
    mds = [x for x in git(["ls-files", "*.md"], d, check=False, acct=acct).stdout.split("\n") if x]
    return {"head": head, "version": AUDIT_VERSION, "checked": stamp_text(), "ok": not problems, "problems": problems,
            "commits": int(commits or 0), "md_files": len(mds), "about": readme_line(d), "account": acct,
            "repo": m["repo"], "personal": m["personal"], "project": m["project"]}


def make_sanitizers(env_files: list[str] | None = None) -> tuple[Sanitizer, Sanitizer, str]:
    pii = load_json(PRIVATE_DIR / "pii.json", {})
    secrets = collect_secrets(env_files or [])
    salt = SANITIZER_VERSION + hashlib.sha1(json.dumps(pii, sort_keys=True).encode()).hexdigest() \
        + hashlib.sha1("\n".join(secrets).encode()).hexdigest() \
        + hashlib.sha1(json.dumps([PERSONAL_ACCT, CFG.get("personal_markers"), PERSONAL_PLACEHOLDER]).encode()).hexdigest()
    return owner_sanitizer(pii, secrets), personal_sanitizer(pii, secrets), salt


def run_audit(state: dict, san_owner: Sanitizer, san_p: Sanitizer, salt: str, force: bool = False,
              only: str | None = None) -> dict:
    cache = load_json(AUDIT_PATH, {})
    vis = live_visibility()
    results = {}
    for m in mirror_list(state):
        if only and m["repo"] != only:
            if m["key"] in cache.get("repos", {}):
                results[m["key"]] = cache["repos"][m["key"]]
            continue
        if not (m["dir"] / ".git").is_dir():
            continue
        prev = cache.get("repos", {}).get(m["key"], {})
        head = git(["rev-parse", "HEAD"], m["dir"], check=False, acct=m["account"]).stdout.strip()
        if not force and prev.get("head") == head and prev.get("version") == AUDIT_VERSION and prev.get("salt") == salt:
            res = prev
        else:
            try:
                res = audit_one(m, san_owner, san_p)
            except Exception as e:  # noqa: BLE001
                res = {"head": head, "ok": False, "problems": [f"检查出错：{str(e)[:150]}"], "account": m["account"],
                       "repo": m["repo"], "personal": m["personal"], "project": m["project"], "checked": stamp_text()}
            res["salt"] = salt
        res["visibility"] = vis.get(m["key"]) or m.get("visibility") or "?"
        results[m["key"]] = res
    out = {"checked": stamp_text(), "repos": results}
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    AUDIT_PATH.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    write_audit_md(out)
    # keep status.json visibility in step with GitHub
    for key, res in results.items():
        acct, repo = key.split("/", 1)
        for n, p in state.get("projects", {}).items():
            if acct == OWNER and n == repo:
                p["visibility"] = res["visibility"]
            pp = p.get("personal") or {}
            if pp.get("account") == acct and pp.get("repo") == repo:
                pp["visibility"] = res["visibility"]
        if acct == OWNER and repo == "work-timestamps":
            state.setdefault("timestamps", {})["visibility"] = res["visibility"]
    return out


def audit_problems(audit: dict) -> list[str]:
    """Lines for STATUS 要处理的: anything wrong in a public repo, and leaks/secrets anywhere."""
    lines = []
    for key, r in audit.get("repos", {}).items():
        if r.get("ok"):
            continue
        public = str(r.get("visibility", "")).upper() == "PUBLIC"
        serious = [x for x in r.get("problems", []) if not x.startswith("历史里有成人")]
        if public or serious:
            lines.append(f"{key}（{'公开！' if public else '私有'}）：" + "；".join(r.get("problems", [])))
    return lines


def write_audit_md(audit: dict) -> None:
    repos = audit.get("repos", {})
    def row(key, r):
        about = f" — {r['about']}" if r.get("about") else ""
        return f"- `{key}`{about}（{r.get('commits', '?')} 个提交，{r.get('md_files', 0)} 个 .md）"
    can_owner = [row(k, r) for k, r in sorted(repos.items()) if r.get("ok") and not r.get("personal")
                 and str(r.get("visibility")).upper() != "PUBLIC"]
    can_personal = [row(k, r) for k, r in sorted(repos.items()) if r.get("ok") and r.get("personal")
                    and str(r.get("visibility")).upper() != "PUBLIC"]
    bad = [f"- `{k}`（{'公开' if str(r.get('visibility')).upper() == 'PUBLIC' else '私有'}）：" + "；".join(r.get("problems", []))
           for k, r in sorted(repos.items()) if not r.get("ok")]
    pub = [f"- `{k}`：{'没问题' if r.get('ok') else '有问题，见上面'}（查于 {r.get('checked', '?')}）"
           for k, r in sorted(repos.items()) if str(r.get("visibility")).upper() == "PUBLIC"]
    lines = ["# 公开前检查（repo-autopush audit）", "",
             f"- 检查时间：{audit.get('checked')}。每个仓库查整段 git 历史：gitleaks 密钥、个人信息/健康词残留，"
             f"{OWNER} 上的仓库另查成人/私人站名。",
             f"- 公开只在三日复盘里由你点名后执行：`python repo_autopush.py publish <仓库名>`（检查不过会拒绝）。", "",
             f"## 可以公开，放在 {OWNER}（求职用）", ""] + (can_owner or ["- 没有"]) + [
             "", f"## 可以公开，放在 {PERSONAL_ACCT}（成人/私人向，和 {OWNER} 不关联）", ""] + (can_personal or ["- 没有"]) + [
             "", "## 脱敏没到位，先别公开", ""] + (bad or ["- 没有"]) + [
             "", "## 已经公开的，每天继续盯", ""] + (pub or ["- 还没有公开的"])
    (STATE_DIR / "AUDIT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def find_mirror(state: dict, repo: str, acct: str | None) -> dict | None:
    hits = [m for m in mirror_list(state) if m["repo"] == repo and (not acct or m["account"] == acct)]
    if len(hits) > 1:
        print(f"{repo} 在两个账号都有，加 --account {OWNER} 或 --account {PERSONAL_ACCT}")
        return None
    return hits[0] if hits else None


def cmd_audit(args) -> int:
    state = load_json(STATE_DIR / "status.json", {"projects": {}})
    env_files: list[str] = []
    for p in CFG.get("projects", []) + discover(state)[0]:
        if Path(p["path"]).is_dir():
            env_files += walk_project(Path(p["path"]), p)[1]
    so, sp, salt = make_sanitizers(env_files)
    out = run_audit(state, so, sp, salt, force=args.force)
    (STATE_DIR / "status.json").write_text(json.dumps(state, ensure_ascii=False, indent=1), encoding="utf-8")
    print((STATE_DIR / "AUDIT.md").read_text(encoding="utf-8"))
    return 0 if not audit_problems(out) else 1


def cmd_publish(args) -> int:
    state = load_json(STATE_DIR / "status.json", {"projects": {}})
    m = find_mirror(state, args.repo, args.account)
    if not m:
        print(f"没找到镜像仓库：{args.repo}")
        return 2
    env_files: list[str] = []
    if m["project"]:
        proj = next((p for p in CFG.get("projects", []) + discover(state)[0] if p["name"] == m["project"]), None)
        if proj and Path(proj["path"]).is_dir():
            env_files = walk_project(Path(proj["path"]), proj)[1]
    so, sp, _salt = make_sanitizers(env_files)
    res = audit_one(m, so, sp)
    if not res["ok"]:
        print(f"不公开 {m['key']}：" + "；".join(res["problems"]))
        return 1
    r = run([CFG["gh"], "repo", "edit", m["key"], "--visibility", "public", "--accept-visibility-change-consequences"],
            env=acct_env(m["account"]), timeout=120)
    if r.returncode != 0:
        print(f"gh repo edit 失败：{(r.stderr or r.stdout).strip()[:300]}")
        return 1
    log(f"publish: {m['key']} made public (audit clean at {res['head'][:8]})")
    cache = load_json(AUDIT_PATH, {"repos": {}})
    res["visibility"] = "PUBLIC"
    cache.setdefault("repos", {})[m["key"]] = {**cache["repos"].get(m["key"], {}), **res}
    AUDIT_PATH.write_text(json.dumps(cache, ensure_ascii=False, indent=1), encoding="utf-8")
    for n, p in state.get("projects", {}).items():
        if not m["personal"] and n == m["repo"]:
            p["visibility"] = "PUBLIC"
        if m["personal"] and (p.get("personal") or {}).get("repo") == m["repo"]:
            p["personal"]["visibility"] = "PUBLIC"
    (STATE_DIR / "status.json").write_text(json.dumps(state, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"已公开：https://github.com/{m['key']}")
    return 0


def _rm_readonly(func, path, _exc):
    os.chmod(path, 0o666)
    func(path)


def cmd_rebuild(args) -> int:
    """Delete a PRIVATE repo on GitHub and push it again from a fresh history.
    Squash is not enough: GitHub keeps force-pushed commits reachable by SHA until Support purges them."""
    state = load_json(STATE_DIR / "status.json", {"projects": {}})
    m = find_mirror(state, args.repo, args.account)
    if not m or not m["project"]:
        print(f"没找到可重建的镜像仓库：{args.repo}")
        return 2
    a = m["account"]
    vis = live_visibility().get(m["key"])
    if vis is None:
        r = run([CFG["gh"], "repo", "view", m["key"], "--json", "name"], env=acct_env(a), timeout=60)
        vis = "GONE" if r.returncode != 0 and "Could not resolve" in (r.stderr + r.stdout) else "?"
    if vis not in ("PRIVATE", "GONE"):
        print(f"{m['key']} 现在是 {vis}：公开过的内容删库也收不回，先告诉用户，不自动处理")
        return 1
    if not args.yes:
        print("删库不可逆：用户明确同意后加 --yes 再跑")
        return 1
    if vis == "PRIVATE":
        st = run([CFG["gh"], "auth", "status"], env=acct_env(a), timeout=60)
        if "delete_repo" not in (st.stdout + st.stderr):
            cfg_dir = account_cfg(a).get("gh_config_dir", "")
            print(f"{a} 的 gh 登录没有 delete_repo 权限。请用户二选一："
                  f"\n  1) 终端跑 GH_CONFIG_DIR=\"{cfg_dir}\" gh auth refresh -h github.com -s delete_repo"
                  f"\n  2) 网页打开 https://github.com/{m['key']}/settings 最下面 Delete this repository；删完再跑本命令")
            return 1
        r = run([CFG["gh"], "repo", "delete", m["key"], "--yes"], env=acct_env(a), timeout=120)
        if r.returncode != 0:
            print(f"删库失败：{(r.stderr or r.stdout).strip()[:200]}")
            return 1
    gd = m["dir"] / ".git"
    if gd.exists():
        shutil.rmtree(gd, onerror=_rm_readonly)
    p = state["projects"].get(m["project"], {})
    rec = p.get("personal") if m["personal"] else p
    for k in ("pushed_sha", "url", "visibility", "first_push", "last_push"):
        (rec or {}).pop(k, None)
    p.pop("marker", None)
    (STATE_DIR / "status.json").write_text(json.dumps(state, ensure_ascii=False, indent=1), encoding="utf-8")
    log(f"rebuild: {m['key']} deleted on GitHub ({vis}), local history dropped; re-pushing {m['project']}")
    print(f"{m['key']}：旧库已删，正在重新建库上传")
    return cmd_run(argparse.Namespace(dry_run=False, only=m["project"], force=True))


# ---------------------------------------------------------------- status

def write_status(state: dict, run_info: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    (STATE_DIR / "status.json").write_text(json.dumps(state, ensure_ascii=False, indent=1), encoding="utf-8")
    projects = state.get("projects", {})
    lines = ["# 自动上传状态（repo-autopush）", ""]
    lines.append(f"- 上次运行：{run_info['started']}，耗时 {run_info['seconds']} 秒，{'试跑（没推）' if run_info['dry'] else '正式'}")
    lines.append(f"- 上次全部成功：{state.get('last_ok', '还没有')}")
    lines.append(f"- 时间戳：{run_info.get('stamp', '没运行')}")
    lines.append(f"- 公开前检查：{run_info.get('audit', '没运行')}（详情 AUDIT.md）")
    blocked = [(n, p) for n, p in projects.items() if str(p.get("status", "")).startswith(("拦住", "出错"))]
    lines += ["", "## 要处理的（被拦住或出错）", ""]
    for n, p in blocked:
        lines.append(f"- {n}：{p['status']}；" + "；".join(p.get("blocked", [])[:5] or [p.get("error", "")]))
    for line in run_info.get("audit_problems", []):
        lines.append(f"- 检查：{line}")
    if not blocked and not run_info.get("audit_problems"):
        lines.append("- 没有")
    new = run_info.get("new", [])
    lines += ["", "## 这次新加的项目", ""] + ([f"- {n}" for n in new] or ["- 没有"])
    stale_days = CFG.get("stale_days", 30)
    stale = []
    for n, p in projects.items():
        lp = p.get("last_push")
        if lp:
            age = (now().replace(tzinfo=None) - dt.datetime.strptime(lp, "%Y-%m-%d %H:%M:%S")).days
            if age > stale_days:
                stale.append(f"- {n}：{age} 天没有新推送")
    lines += ["", f"## 超过 {stale_days} 天没新推送的", ""] + (stale or ["- 没有"])
    cands = run_info.get("candidates", [])
    lines += ["", "## 候选（没自动传）", ""] + ([f"- {c['name']}：{c['why']}" for c in cands] or ["- 没有"])
    lines += ["", "## 全部项目", "", f"| 项目 | 状态 | 文件 | 替换 | 公开? | 上次推送 | 分到 {PERSONAL_ACCT} |", "|---|---|---|---|---|---|---|"]
    for n in sorted(projects):
        p = projects[n]
        c = p.get("counts", {})
        repl = ", ".join(f"{k} {v}" for k, v in sorted(c.items())) or "0"
        vis = "公开" if str(p.get("visibility", "")).upper() == "PUBLIC" else "私有" if p.get("visibility") else "-"
        pp = p.get("personal") or {}
        lines.append(f"| {n} | {p.get('status', '')} | {p.get('files', 0)} | {repl} | {vis} | {p.get('last_push', '-')} | "
                     f"{pp.get('files', 0) if pp else '-'} |")
    (STATE_DIR / "STATUS.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------- commands

def cmd_run(args) -> int:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    lock = STATE_DIR / "run.lock"
    if lock.exists() and time.time() - lock.stat().st_mtime < 7200:
        log("another run is still going (run.lock younger than 2h); exiting")
        return 0
    lock.write_text(str(os.getpid()), encoding="utf-8")
    t0 = time.time()
    started = stamp_text()
    state = load_json(STATE_DIR / "status.json", {"projects": {}})
    state.setdefault("projects", {})
    run_info = {"started": started, "dry": args.dry_run, "new": []}
    ok = True
    try:
        auto, _skipped, candidates = discover(state)
        run_info["candidates"] = candidates
        projects = list(CFG.get("projects", [])) + auto
        if args.only:
            projects = [p for p in projects if p["name"] == args.only]
        walked = []
        env_files: list[str] = []
        for p in projects:
            root = Path(p["path"])
            if not root.is_dir():
                state["projects"].setdefault(p["name"], {})["status"] = "出错：文件夹不存在"
                ok = False
                continue
            files, envs = walk_project(root, p)
            env_files += envs
            walked.append((p, files))
        san, san_pers, salt = make_sanitizers(env_files)
        san_p = san_pers if PERSONAL_RX else None
        log(f"run start: {len(walked)} projects, personal routing={'on' if san_p else 'off'}, dry={args.dry_run}")
        for p, files in walked:
            name = p["name"]
            is_new = name not in state["projects"] or not state["projects"][name].get("pushed_sha")
            try:
                rec = sync_project(p, files, san, salt, state, args.dry_run, args.force, san_p)
            except Exception as e:  # noqa: BLE001
                rec = dict(state["projects"].get(name, {}))
                rec.update({"status": "出错", "error": str(e)[:300], "path": p["path"], "path_norm": norm_path(p["path"]),
                            "auto": bool(p.get("auto"))})
                log(f"{name}: ERROR {traceback.format_exc(limit=2).strip()[-400:]}")
            if str(rec.get("status", "")).startswith(("拦住", "出错")):
                ok = False
            if is_new and rec.get("status", "").startswith("已推送"):
                run_info["new"].append(name)
            if args.dry_run:
                run_info.setdefault("dry_results", {})[name] = rec
            else:
                state["projects"][name] = rec
            log(f"{name}: {rec.get('status')} files={rec.get('files')} written={rec.get('written', '-')} "
                f"counts={rec.get('counts', {})} gitleaks={rec.get('gitleaks_first', '-')} blocked={rec.get('blocked', [])[:3]}")
        if not args.dry_run and not args.only:
            try:
                run_info["stamp"] = stamp_heads(state)
            except Exception as e:  # noqa: BLE001
                run_info["stamp"] = f"出错：{str(e)[:200]}"
                log(f"timestamps: ERROR {e}")
            try:
                t_a = time.time()
                audit = run_audit(state, san, san_pers, salt)
                probs = audit_problems(audit)
                run_info["audit_problems"] = probs
                n_ok = sum(1 for r in audit["repos"].values() if r.get("ok"))
                run_info["audit"] = f"{n_ok}/{len(audit['repos'])} 个仓库干净，{len(probs)} 个要处理（{round(time.time() - t_a, 1)} 秒）"
                log(f"audit: {run_info['audit']}")
            except Exception as e:  # noqa: BLE001
                run_info["audit"] = f"出错：{str(e)[:200]}"
                log(f"audit: ERROR {traceback.format_exc(limit=2).strip()[-300:]}")
        if ok and not args.dry_run:
            state["last_ok"] = started
    finally:
        run_info["seconds"] = round(time.time() - t0, 1)
        if args.dry_run:
            shown = {"projects": {**state["projects"], **run_info.get("dry_results", {})}, "last_ok": state.get("last_ok")}
            write_status_dry(shown, run_info)
        else:
            state["last_run"] = started
            write_status(state, run_info)
        lock.unlink(missing_ok=True)
        log(f"run end: {run_info['seconds']}s ok={ok}")
    return 0 if ok else 1


def write_status_dry(state: dict, run_info: dict) -> None:
    path = STATE_DIR / "dry-run.json"
    path.write_text(json.dumps({"run": run_info, "projects": state["projects"]}, ensure_ascii=False, indent=1, default=str),
                    encoding="utf-8")


def cmd_discover(_args) -> int:
    state = load_json(STATE_DIR / "status.json", {"projects": {}})
    found, skipped, candidates = discover(state)
    print("== 会自动上传 ==")
    for p in found:
        m = p["metrics"]
        print(f"  {p['folder']} -> {p['name']}  (代码文件 {m['files']}，活跃 {m['days']} 天，{m['idle_days']} 天前改过)")
    print("== 候选 ==")
    for c in candidates:
        print(f"  {c['name']}: {c['why']}")
    print("== 跳过 ==")
    for s in skipped:
        print(f"  {s['name']}: {s['why']}")
    return 0


def cmd_precheck(args) -> int:
    mirror = MIRROR_ROOT / args.repo
    if not (mirror / ".git").is_dir():
        print(f"没有这个镜像：{mirror}")
        return 2
    san = make_sanitizers()[0]
    report = STAGING_ROOT / f"_precheck-{args.repo}.json"
    report.parent.mkdir(parents=True, exist_ok=True)
    r = run([CFG["gitleaks"], "git", str(mirror), "--report-format", "json", "--report-path", str(report),
             "--no-banner", "--exit-code", "0", "--redact", "--log-level", "error"], timeout=900)
    findings = json.loads(report.read_text(encoding="utf-8") or "[]") if report.exists() else []
    report.unlink(missing_ok=True)
    history = git(["log", "-p", "--all", "--no-color"], mirror, timeout=900).stdout
    leak_counts = Counter(san.leaks(history))
    mds = git(["ls-files", "*.md"], mirror).stdout.split()
    commits = git(["rev-list", "--all", "--count"], mirror).stdout.strip()
    print(f"仓库 {args.repo}：{commits} 个提交")
    print(f"gitleaks（整段历史）：{len(findings)} 处" + ("" if r.returncode == 0 else f"（运行出错：{r.stderr.strip()[:150]}）"))
    for f in findings[:20]:
        print(f"  {f.get('RuleID')} {f.get('File')}:{f.get('StartLine')} commit {str(f.get('Commit'))[:8]}")
    print(f"历史里个人信息/健康词残留：{dict(leak_counts) or '没有'}")
    print(f"要人工过一眼的 .md 文件（{len(mds)} 个）：")
    for m in mds[:60]:
        print(f"  {m}")
    print("\n公开：只在三日复盘里你点名后执行 `python repo_autopush.py publish <仓库名>`（会先重查一遍）")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    pr = sub.add_parser("run")
    pr.add_argument("--dry-run", action="store_true")
    pr.add_argument("--only")
    pr.add_argument("--force", action="store_true")
    sub.add_parser("discover")
    pc = sub.add_parser("precheck")
    pc.add_argument("repo")
    pa = sub.add_parser("audit")
    pa.add_argument("--force", action="store_true")
    for name in ("publish", "rebuild"):
        sp = sub.add_parser(name)
        sp.add_argument("repo")
        sp.add_argument("--account")
        if name == "rebuild":
            sp.add_argument("--yes", action="store_true")
    args = ap.parse_args()
    return {"run": cmd_run, "discover": cmd_discover, "precheck": cmd_precheck, "audit": cmd_audit,
            "publish": cmd_publish, "rebuild": cmd_rebuild}[args.cmd](args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception:  # noqa: BLE001
        log("fatal: " + traceback.format_exc()[-800:])
        sys.exit(3)
