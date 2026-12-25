"""Repo-wide zero-leakage security scan and documentation reference integrity tests."""

from __future__ import annotations

import ipaddress
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".agent_team",
        "__pycache__",
        ".pytest_cache",
        ".venv",
        "venv",
    }
)

REQUIRED_REPO_FILES = (
    "README.md",
    "docs/COST_AND_SECURITY.md",
    "docs/TROUBLESHOOTING.md",
    "scripts/deploy_sui.sh",
    "scripts/build_clash_profile.py",
    "templates/docker-compose.yml",
    "templates/clash-single.example.yaml",
    "templates/clash-dual-fallback.example.yaml",
)

DOC_FILES = (
    "README.md",
    "docs/COST_AND_SECURITY.md",
    "docs/TROUBLESHOOTING.md",
)

# Allowed IPv4 CIDRs:
# - RFC 5737 documentation blocks: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
# - RFC 1918 private networks: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
# - Loopback: 127.0.0.0/8
# - Unspecified: 0.0.0.0/8
# - RFC 2544 Clash fake-ip benchmark block: 198.18.0.0/15
ALLOWED_IPV4_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)

# Explicitly allowlisted public DNS resolver examples used in Clash DNS config
ALLOWED_PUBLIC_DNS_IPS = frozenset(
    {
        ipaddress.IPv4Address("1.1.1.1"),
        ipaddress.IPv4Address("1.0.0.1"),
        ipaddress.IPv4Address("8.8.8.8"),
        ipaddress.IPv4Address("8.8.4.4"),
        ipaddress.IPv4Address("223.5.5.5"),
        ipaddress.IPv4Address("223.6.6.6"),
        ipaddress.IPv4Address("119.29.29.29"),
    }
)

IPV4_RE = re.compile(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])")
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
PLACEHOLDER_UUID_RE = re.compile(
    r"^(?:00000000-0000-4000-8000-0000000000[0-9a-fA-F]{2}"
    r"|00000000-0000-0000-0000-0000000000[0-9a-fA-F]{2}"
    r"|11111111-1111-4111-8111-1111111111[0-9a-fA-F]{2})$"
)

# X25519 / Reality public & private key patterns
X25519_PUBLIC_PATTERNS = (
    re.compile(r"""(?i)(?:public[-_]?key["']?\s*[:=]\s*|\bpbk=)["']?([A-Za-z0-9_-]{43})["']?"""),
    re.compile(r"""(?:--(?:backup-)?(?:public-key|pbk)\s+)["']?([A-Za-z0-9_-]{43})["']?"""),
)
X25519_PRIVATE_PATTERNS = (
    re.compile(r"""(?i)(?:private[-_]?key["']?\s*[:=]\s*)["']?([A-Za-z0-9_/+=-]{32,})["']?"""),
    re.compile(r"-----BEGIN [A-Z0-9 ]*" + "PRIVATE" + r" KEY-----"),
)
PLACEHOLDER_KEY_PREFIXES = (
    "REPLACE_WITH_",
    "EXAMPLE_",
    "PLACEHOLDER_",
    "DUMMY_",
    "TEST_",
)

# Private host paths & forbidden local file references (assembled dynamically to avoid self-match)
PRIVATE_HOST_PATH_PATTERNS = (
    ("windows-user-path", re.compile(r"(?i)[A-Z]:[/\\]" + "Users" + r"[/\\]")),
    ("windows-project-path", re.compile(r"(?i)[A-Z]:[/\\]" + "Code" + "Projects" + r"[/\\]")),
    ("macos-user-path", re.compile(r"/" + "Users" + r"/[A-Za-z0-9._-]+/")),
    ("personal-repo-slug", re.compile(r"(?i)" + "tony" + "vpn-ops")),
)
LOCAL_SECRET_REF_RE = re.compile(r"(?<![A-Za-z0-9_])\.local_[A-Za-z0-9_.*-]+")

# Files that legitimately list `.local_*` as an ignore rule or scanner rule
LOCAL_REF_EXEMPT_FILES = frozenset(
    {
        ".gitignore",
        "tests/test_secret_leak_scan.py",
    }
)

FORBIDDEN_FILENAME_PATTERNS = (
    re.compile(r"^\.local_"),
    re.compile(r"\.secret\."),
    re.compile(r"^generated_.*\.(?:ya?ml)$", re.IGNORECASE),
    re.compile(r"^\.env(?:\..+)?$"),
    re.compile(r"\.(?:key|pem|p12|db|sqlite|sqlite3)$", re.IGNORECASE),
)

MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
REPO_PATH_REF_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])((?:scripts|templates|docs|tests)/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)"
)


def iter_repo_files(root: Path = REPO_ROOT) -> list[Path]:
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        rel_parts = path.relative_to(root).parts
        if any(part in EXCLUDED_DIRS for part in rel_parts):
            continue
        if path.is_file():
            files.append(path)
    return files


def is_allowed_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        # Invalid IPv4 strings (e.g., 999.999.999.999 in negative validator tests)
        return True
    if addr in ALLOWED_PUBLIC_DNS_IPS:
        return True
    return any(addr in network for network in ALLOWED_IPV4_NETWORKS)


def is_placeholder_key(value: str) -> bool:
    if value.startswith(PLACEHOLDER_KEY_PREFIXES):
        return True
    return len(set(value)) <= 3


def scan_text_for_secret_leaks(text: str, rel_label: str) -> list[str]:
    findings: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        # 1. Non-reserved public IPv4 addresses
        for match in IPV4_RE.finditer(line):
            ip_str = match.group(1)
            if not is_allowed_ipv4(ip_str):
                findings.append(f"{rel_label}:{line_no}: non-reserved public IPv4 '{ip_str}'")

        # 2. Real UUIDs
        for match in UUID_RE.finditer(line):
            uid = match.group(0)
            if not PLACEHOLDER_UUID_RE.match(uid):
                findings.append(f"{rel_label}:{line_no}: non-placeholder UUID '{uid}'")

        # 3. Real X25519 public keys
        for pattern in X25519_PUBLIC_PATTERNS:
            for match in pattern.finditer(line):
                key_val = match.group(1)
                if not is_placeholder_key(key_val):
                    findings.append(f"{rel_label}:{line_no}: non-placeholder X25519 public key")

        # 4. Real private keys or PEM headers
        for pattern in X25519_PRIVATE_PATTERNS:
            for match in pattern.finditer(line):
                if match.lastindex:
                    val = match.group(1)
                    if not is_placeholder_key(val):
                        findings.append(f"{rel_label}:{line_no}: non-placeholder private key value")
                else:
                    findings.append(f"{rel_label}:{line_no}: private key PEM header detected")

        # 5. Private host paths
        for label, pattern in PRIVATE_HOST_PATH_PATTERNS:
            if pattern.search(line):
                findings.append(f"{rel_label}:{line_no}: forbidden private host path ({label})")

        # 6. References to .local_ secret files
        if rel_label not in LOCAL_REF_EXEMPT_FILES and LOCAL_SECRET_REF_RE.search(line):
            findings.append(f"{rel_label}:{line_no}: forbidden '.local_' secret file reference")

    return findings


def _strip_code_blocks_for_link_scan(markdown: str) -> str:
    """Remove fenced code blocks when extracting markdown links."""
    out: list[str] = []
    in_fence = False
    for line in markdown.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append(line)
    return "\n".join(out)


def _extract_deploy_sui_flags() -> set[str]:
    text = (REPO_ROOT / "scripts" / "deploy_sui.sh").read_text(encoding="utf-8")
    return set(re.findall(r"--[a-z][a-z0-9-]*", text)) | {"-h"}


def _extract_build_clash_flags() -> set[str]:
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "build_clash_profile.py"), "--help"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return set(re.findall(r"(?<![A-Za-z0-9-])(--[a-z][a-z0-9-]*|-[a-zA-Z])\b", proc.stdout))


def test_required_documentation_and_repo_files_exist() -> None:
    missing = [rel for rel in REQUIRED_REPO_FILES if not (REPO_ROOT / rel).is_file()]
    assert not missing, f"Missing required repository files: {missing}"


def test_no_forbidden_local_or_secret_files_present() -> None:
    violations: list[str] = []
    for path in iter_repo_files(REPO_ROOT):
        if path.name == ".env.example":
            continue
        if any(pat.search(path.name) for pat in FORBIDDEN_FILENAME_PATTERNS):
            violations.append(path.relative_to(REPO_ROOT).as_posix())
    assert not violations, f"Forbidden local/secret files found in repo: {violations}"


def test_repo_wide_zero_leakage_scan() -> None:
    files = iter_repo_files(REPO_ROOT)
    scanned_rel = {f.relative_to(REPO_ROOT).as_posix() for f in files}
    for req in REQUIRED_REPO_FILES:
        assert req in scanned_rel, f"Expected file '{req}' was not scanned"

    violations: list[str] = []
    for file_path in files:
        try:
            text = file_path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        rel = file_path.relative_to(REPO_ROOT).as_posix()
        violations.extend(scan_text_for_secret_leaks(text, rel))

    assert not violations, "Secret/asset leakage detected:\n" + "\n".join(violations)


def test_markdown_links_and_repo_path_references_are_valid() -> None:
    errors: list[str] = []
    for doc_rel in DOC_FILES:
        doc_path = REPO_ROOT / doc_rel
        assert doc_path.is_file(), f"Documentation file missing: {doc_rel}"
        text = doc_path.read_text(encoding="utf-8")

        # 1. Check relative Markdown links outside fenced code blocks
        prose = _strip_code_blocks_for_link_scan(text)
        for match in MD_LINK_RE.finditer(prose):
            raw_target = match.group(1).strip().split()[0]
            if raw_target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            file_part = raw_target.split("#", 1)[0]
            if not file_part:
                continue
            resolved = (doc_path.parent / file_part).resolve()
            if not resolved.exists():
                errors.append(f"{doc_rel}: broken relative link '{raw_target}'")

        # 2. Check all explicit repo file references (scripts/*, templates/*, docs/*, tests/*)
        for line_no, line in enumerate(text.splitlines(), start=1):
            for match in REPO_PATH_REF_RE.finditer(line):
                ref = match.group(1).rstrip(".,;:)")
                if not (REPO_ROOT / ref).exists():
                    errors.append(f"{doc_rel}:{line_no}: referenced repo path does not exist: '{ref}'")

    assert not errors, "Invalid documentation paths/links:\n" + "\n".join(errors)


def test_documented_cli_commands_match_actual_script_options() -> None:
    deploy_flags = _extract_deploy_sui_flags()
    clash_flags = _extract_build_clash_flags()
    errors: list[str] = []

    for doc_rel in DOC_FILES:
        doc_path = REPO_ROOT / doc_rel
        text = doc_path.read_text(encoding="utf-8")
        # Join backslash-continued shell commands so multi-line CLI invocations are checked whole
        joined = re.sub(r"\\\r?\n\s*", " ", text)
        for line_no, line in enumerate(joined.splitlines(), start=1):
            if "scripts/deploy_sui.sh" in line:
                cmd_part = line.split("scripts/deploy_sui.sh", 1)[1]
                for flag in re.findall(r"(?<!\S)(--[a-z][a-z0-9-]*)(?=[=\s`'\".,;)]|$)", cmd_part):
                    if flag not in deploy_flags:
                        errors.append(f"{doc_rel}:{line_no}: unknown deploy_sui.sh flag '{flag}'")
            if "scripts/build_clash_profile.py" in line:
                cmd_part = line.split("scripts/build_clash_profile.py", 1)[1]
                for flag in re.findall(r"(?<!\S)(--[a-z][a-z0-9-]*)(?=[=\s`'\".,;)]|$)", cmd_part):
                    if flag not in clash_flags:
                        errors.append(
                            f"{doc_rel}:{line_no}: unknown build_clash_profile.py flag '{flag}'"
                        )

    assert not errors, "Documented CLI flags do not match scripts:\n" + "\n".join(errors)


def test_scanner_detects_synthetic_leaks() -> None:
    """Self-test ensuring the scanner flags every required secret/leak category."""
    fake_ip = ".".join(["35", "220", "14", "88"])
    fake_uuid = "-".join(["d4e5f6a1", "8c9b", "4e21", "9f33", "7a6b5c4d3e2f"])
    fake_x25519_pub = "kL8mN3pQ9rS2tV5wX7yZ1aB4cD6eF0gH2jK4mN6pQ8r"
    fake_x25519_priv = "zA9yB8xC7wD6vE5uF4tG3sH2rI1qJ0pK9oL8nM7mN6l"
    fake_win_user = "C:\\" + "Users" + "\\bob\\config.yaml"
    fake_win_proj = "D:\\" + "Code" + "Projects" + "\\secret-ops\\node.yaml"
    fake_mac_user = "/" + "Users" + "/bob/clash.yaml"
    fake_personal_slug = "github.com/user/" + "tony" + "vpn-ops"
    fake_local_ref = "." + "local_nodes.json"

    synthetic = "\n".join(
        [
            f"server: {fake_ip}",
            f"uuid: {fake_uuid}",
            f"public-key: {fake_x25519_pub}",
            f"private-key: {fake_x25519_priv}",
            f"win1: {fake_win_user}",
            f"win2: {fake_win_proj}",
            f"mac: {fake_mac_user}",
            f"slug: {fake_personal_slug}",
            f"local: {fake_local_ref}",
        ]
    )
    findings = scan_text_for_secret_leaks(synthetic, "<synthetic>")
    assert len(findings) == 9, f"Expected 9 leak detections, got {len(findings)}: {findings}"
