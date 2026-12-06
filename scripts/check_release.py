"""Check tracked publication contents without reading ignored private files."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import posixpath
import re
import subprocess
import sys
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
PRIVATE_DIRS = {".venv", "venv", "history", "exports", "work", "__pycache__", ".pytest_cache"}
IMAGE_SUFFIXES = {".png", ".jpg", ".jpeg", ".ico", ".webp"}

TOKEN_PATTERNS = [
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
]

USER_PATH_PATTERN = re.compile(
    r"(?:\bUsers\\(?!(?:YourName|Public)(?:\\|$|[\s\"'<>`)]))[A-Za-z0-9_.-]+"
    r"|(?:[A-Za-z]:)?/Users/(?!(?:YourName|Public)(?:/|$|[\s\"'<>`)]))[A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)

PROXY_URI_PATTERN = re.compile(
    r"\b(?:vmess|vless|trojan|hy2|hysteria2|tuic)://([A-Za-z0-9+/=_~.-][^\s\"'<>`)]+)",
    re.IGNORECASE,
)

SUB_TOKEN_URL_PATTERN = re.compile(
    r"https?://[^\s\"'<>`)]*[?&]token=([A-Za-z0-9_~.%+-]{4,})",
    re.IGNORECASE,
)

PLACEHOLDER_URI_PATTERN = re.compile(
    r"(?:example\.(?:com|org|net|invalid)|localhost|127\.0\.0\.1"
    r"|192\.0\.2\.|198\.51\.100\.|203\.0\.113\."
    r"|\bdemo\b|xxx|YOUR_|placeholder|\.\.\.|\*\*\*|\$\{?)",
    re.IGNORECASE,
)

FENCED_CODE_BLOCK_RE = re.compile(r"(?ms)^[ \t]*(`{3,}|~{3,}).*?^[ \t]*\1[^\n]*$")
INLINE_CODE_SPAN_RE = re.compile(r"`[^`\n]+`")
MARKDOWN_LINK_RE = re.compile(r"\]\(([^)]+)\)")

REQUIRED_PUBLICATION_FILES = (
    "LICENSE",
    "LICENSES/GPL-3.0.txt",
    "THIRD_PARTY_NOTICES.md",
    "README.md",
    "README_EN.md",
    "SECURITY.md",
    ".github/workflows/tests.yml",
    ".github/workflows/release.yml",
    "start.cmd",
    "一键检测当前订阅.cmd",
    "start-ui.cmd",
    "启动可视化面板.cmd",
    "portable_entry.py",
    "requirements-cli.txt",
    "scripts/launch_cli.py",
    "scripts/launch_ui.py",
    "scripts/launch_web.ps1",
    "scripts/ai_check.py",
    "scripts/claude_ip_preflight.ps1",
    "AGENTS.md",
    "CLAUDE.md",
)


def _strip_markdown_code(text: str) -> str:
    without_fences = FENCED_CODE_BLOCK_RE.sub("", text)
    return INLINE_CODE_SPAN_RE.sub("", without_fences)


def _resolve_tracked_link(md_path: Path, raw_link: str) -> str | None:
    cleaned = raw_link.strip()
    if not cleaned:
        return None
    if cleaned.startswith("<") and ">" in cleaned:
        link = cleaned[1 : cleaned.index(">")].strip()
    else:
        link = cleaned.split()[0].strip()
    if not link or link.startswith("#") or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", link):
        return None
    target = link.split("#", 1)[0].split("?", 1)[0]
    if not target:
        return None
    decoded = unquote(target).replace("\\", "/")
    parent_posix = md_path.parent.as_posix()
    joined = posixpath.normpath(posixpath.join(parent_posix, decoded))
    if joined.startswith("./"):
        joined = joined[2:]
    return joined


def scan_tracked_files(
    paths: list[Path],
    *,
    root: Path = ROOT,
    check_project_layout: bool = True,
) -> list[str]:
    issues: list[str] = []
    tracked_posix = {p.as_posix() for p in paths}
    tracked_dirs = {
        parent.as_posix()
        for p in paths
        for parent in p.parents
        if parent.as_posix() != "."
    }

    for path in paths:
        posix_name = path.as_posix()
        suffix_lower = path.suffix.lower()
        is_test_file = bool(path.parts and path.parts[0] == "tests")

        if (
            PRIVATE_DIRS.intersection(path.parts)
            or path.name == "config.yaml"
            or path.name.startswith(".env")
            or suffix_lower in {".log", ".exe"}
        ):
            issues.append(f"private or binary runtime path tracked: {posix_name}")

        data = (root / path).read_bytes()

        if suffix_lower == ".cmd":
            if data.startswith(b"\xef\xbb\xbf"):
                issues.append(f"UTF-8 BOM forbidden in .cmd file: {posix_name}")
            stripped_crlf = data.replace(b"\r\n", b"")
            if (data and b"\r\n" not in data) or b"\n" in stripped_crlf or b"\r" in stripped_crlf:
                issues.append(f"non-CRLF line endings in .cmd file: {posix_name}")

        if suffix_lower == ".ps1":
            has_bom = data.startswith(b"\xef\xbb\xbf")
            payload = data[3:] if has_bom else data
            if any(byte >= 128 for byte in payload) and not has_bom:
                issues.append(f"missing UTF-8 BOM in non-ASCII .ps1 file: {posix_name}")

        if suffix_lower in IMAGE_SUFFIXES:
            continue

        text = data.decode("utf-8-sig", errors="replace")
        for number, line in enumerate(text.splitlines(), 1):
            # Never echo matched content: only filename and line number.
            if any(pattern.search(line) for pattern in TOKEN_PATTERNS):
                issues.append(f"credential-like content: {posix_name}:{number}")
            if USER_PATH_PATTERN.search(line):
                issues.append(f"personal user path content: {posix_name}:{number}")
            if not is_test_file:
                for uri_match in PROXY_URI_PATTERN.finditer(line):
                    if not PLACEHOLDER_URI_PATTERN.search(uri_match.group(0)):
                        issues.append(f"credential-like proxy URI: {posix_name}:{number}")
                        break
                for sub_match in SUB_TOKEN_URL_PATTERN.finditer(line):
                    if not PLACEHOLDER_URI_PATTERN.search(sub_match.group(0)):
                        issues.append(f"credential-like subscription URL: {posix_name}:{number}")
                        break

        if suffix_lower == ".md":
            scannable_md = _strip_markdown_code(text)
            for raw_link in MARKDOWN_LINK_RE.findall(scannable_md):
                resolved = _resolve_tracked_link(path, raw_link)
                if resolved is None:
                    continue
                target_raw = raw_link.strip().split()[0].strip("<>").split("#", 1)[0]
                if resolved not in tracked_posix and resolved not in tracked_dirs:
                    issues.append(f"broken local link: {posix_name} -> {target_raw}")

    if check_project_layout:
        vendor = root / "static" / "vendor"
        manifest = json.loads((vendor / "manifest.json").read_text(encoding="utf-8-sig"))
        for entry in manifest:
            vendor_bytes = (vendor / entry["path"]).read_bytes()
            if len(vendor_bytes) != entry["bytes"] or hashlib.sha256(vendor_bytes).hexdigest() != entry["sha256"]:
                issues.append(f"vendor checksum mismatch: {entry['path']}")
        for required in REQUIRED_PUBLICATION_FILES:
            if required not in tracked_posix:
                issues.append(f"required publication file missing: {required}")

    return issues


def main(tracked_paths=None, *, root: Path = ROOT, check_project_layout: bool = True) -> int:
    if tracked_paths is None:
        result = subprocess.run(
            ["git", "-c", "core.quotepath=false", "ls-files", "-z"],
            cwd=root,
            capture_output=True,
            check=True,
        )
        paths = [Path(name) for name in result.stdout.decode("utf-8").split("\0") if name]
    else:
        paths = [Path(name) for name in tracked_paths if name]
    if not paths:
        print("FAIL: no tracked files; stage the reviewed source snapshot first.")
        return 1
    issues = scan_tracked_files(paths, root=root, check_project_layout=check_project_layout)
    if issues:
        for issue in issues:
            print(f"FAIL: {issue}")
        return 1
    print(
        f"PASS: {len(paths)} tracked files; runtime path exclusions, token/URI/path patterns, "
        "script encodings, local links, licenses and vendor checksums checked."
    )
    print("This bounded check is not a guarantee that arbitrary sensitive content is absent.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
