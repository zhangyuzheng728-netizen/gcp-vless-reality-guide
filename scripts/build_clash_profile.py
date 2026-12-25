#!/usr/bin/env python3
"""Pure Python 3.12 stdlib CLI for generating and strictly validating Clash Verge Rev
(Mihomo) VLESS + Reality + XTLS-Vision profiles and mobile vless:// share links.
"""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

# ---------------------------------------------------------------------------
# Constants & Patterns
# ---------------------------------------------------------------------------

UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
PUBLIC_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]*$")
PURE_NUMERIC_RE = re.compile(r"^[+-]?(?:0[xX][0-9a-fA-F]+|0[oO][0-7]+|[0-9]+)$")
SCIENTIFIC_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?[eE][+-]?\d+$")
DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

BUILTIN_POLICIES = frozenset({"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"})
RESERVED_GROUP_NAMES = frozenset({"PROXY", "Fallback", "Auto"}) | BUILTIN_POLICIES
VALID_GROUP_TYPES = frozenset({"select", "fallback", "url-test", "load-balance", "relay"})

DEFAULT_MIXED_PORT = 7890
DEFAULT_FLOW = "xtls-rprx-vision"
DEFAULT_FINGERPRINT = "chrome"
DEFAULT_NETWORK = "tcp"
MIN_NODES = 1
MAX_NODES = 2

# Clash Verge Rev / Clash / Mihomo runtime directory names that must never be overwritten directly.
FORBIDDEN_RUNTIME_DIR_NAMES = frozenset(
    {
        "io.github.clash-verge-rev.clash-verge-rev",
        "clash-verge-rev",
        "clash-verge",
    }
)
FORBIDDEN_CONFIG_SUBDIRS = frozenset({"clash", "mihomo", "clash-verge", "clash-verge-rev"})


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class NodeConfig:
    name: str
    server: str
    port: int
    uuid: str
    public_key: str
    short_id: str
    servername: str
    flow: str = DEFAULT_FLOW
    client_fingerprint: str = DEFAULT_FINGERPRINT
    network: str = DEFAULT_NETWORK
    udp: bool = True


@dataclass(frozen=True)
class ParsedScalar:
    value: str
    raw: str
    quote_style: str  # "double" | "single" | "unquoted"
    line_no: int


# ---------------------------------------------------------------------------
# Field Validators
# ---------------------------------------------------------------------------


def validate_name(value: Any, prefix: str = "") -> list[str]:
    errors: list[str] = []
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{prefix}name 不能为空。")
        return errors
    if CONTROL_CHAR_RE.search(value):
        errors.append(f"{prefix}name 包含非法控制字符。")
    return errors


def validate_server(value: Any, prefix: str = "") -> list[str]:
    errors: list[str] = []
    if not isinstance(value, str) or not value.strip():
        errors.append(f"{prefix}server 不能为空。")
        return errors

    raw = value
    if CONTROL_CHAR_RE.search(raw) or any(ch.isspace() for ch in raw):
        errors.append(f"{prefix}server '{raw}' 不能包含空白或控制字符。")
        return errors

    lowered = raw.lower()
    if "://" in lowered or lowered.startswith(("http:", "https:")):
        errors.append(
            f"{prefix}server '{raw}' 不能包含协议头（如 http:// 或 https://），请仅填写 IP 或纯域名。"
        )
        return errors

    if "/" in raw or "?" in raw or "#" in raw:
        errors.append(f"{prefix}server '{raw}' 不能包含路径斜杠或 URL 参数。")
        return errors

    # 1. Valid IPv4 or IPv6
    try:
        ipaddress.ip_address(raw)
        return []
    except ValueError:
        pass

    # Reject malformed IPv6 or host:port
    if ":" in raw:
        errors.append(
            f"{prefix}server '{raw}' 不是合法的 IPv6 地址（也不应携带端口，端口请填写在 port 字段）。"
        )
        return errors

    # Reject all-numeric dotted strings that failed IPv4 parsing (e.g. 999.999.999.999)
    labels = raw.split(".")
    if all(label.isdigit() for label in labels):
        errors.append(f"{prefix}server '{raw}' 不是合法的 IPv4 地址。")
        return errors

    # 2. Valid hostname / domain
    if len(raw) > 253 or raw.startswith(".") or raw.endswith("."):
        errors.append(f"{prefix}server '{raw}' 域名格式非法。")
        return errors

    for label in labels:
        if not DOMAIN_LABEL_RE.match(label):
            errors.append(f"{prefix}server '{raw}' 包含非法域名标签 '{label}'。")
            return errors

    if len(labels) > 1 and labels[-1].isdigit():
        errors.append(f"{prefix}server '{raw}' 顶级域名不能为纯数字。")
        return errors

    return errors


def validate_port(value: Any, prefix: str = "") -> tuple[int | None, list[str]]:
    if isinstance(value, bool):
        return None, [f"{prefix}port 不能为布尔值，必须为 1-65535 范围内的整数。"]

    if isinstance(value, int):
        port_int = value
    elif isinstance(value, str):
        s = value.strip()
        if not s or not re.fullmatch(r"[0-9]+", s):
            return None, [f"{prefix}port '{value}' 非法，必须为 1-65535 范围内的正整数。"]
        port_int = int(s)
    else:
        return None, [f"{prefix}port '{value}' 非法，必须为 1-65535 范围内的正整数。"]

    if port_int < 1 or port_int > 65535:
        return None, [f"{prefix}port '{port_int}' 超出范围，必须为 1-65535 之间的端口。"]

    return port_int, []


def validate_uuid(value: Any, prefix: str = "") -> list[str]:
    if not isinstance(value, str) or not UUID_RE.match(value):
        return [
            f"{prefix}uuid '{value}' 格式非法，必须为标准 8-4-4-4-12 十六进制 UUID"
            "（例如 00000000-0000-4000-8000-000000000001）。"
        ]
    return []


def validate_public_key(value: Any, prefix: str = "") -> list[str]:
    if not isinstance(value, str) or not value:
        return [f"{prefix}public-key 不能为空，必须为 43 位 URL-safe Base64 字符串。"]
    if len(value) != 43:
        return [
            f"{prefix}public-key 长度为 {len(value)}，必须严格为 43 位 URL-safe Base64（[A-Za-z0-9_-]{{43}}）。"
        ]
    if not PUBLIC_KEY_RE.match(value):
        return [
            f"{prefix}public-key 包含非法字符，仅允许 URL-safe Base64 字符集 [A-Za-z0-9_-]（禁止 + / =）。"
        ]
    return []


def validate_short_id(
    value: Any,
    *,
    quote_style: str | None = None,
    raw_value: str | None = None,
    prefix: str = "",
) -> list[str]:
    errors: list[str] = []

    # YAML raw quote-style checks (strict double-quote enforcement)
    if quote_style is not None:
        raw_check = (raw_value if raw_value is not None else str(value)).strip()
        if quote_style != "double":
            if quote_style == "unquoted" and SCIENTIFIC_RE.match(raw_check):
                errors.append(
                    f"{prefix}short-id ({raw_check}) 未加双引号且符合科学计数法格式，"
                    'YAML 会将其解析为浮点数导致 Reality 握手失败，请强制使用双引号包裹（例如 short-id: "01234567"）。'
                )
            elif quote_style == "unquoted" and PURE_NUMERIC_RE.match(raw_check):
                errors.append(
                    f"{prefix}short-id ({raw_check}) 未加双引号且为纯数字，"
                    'YAML 会将其解析为整数或八进制（丢失前导零）导致 Reality 握手失败，请强制使用双引号包裹（例如 short-id: "01234567"）。'
                )
            else:
                errors.append(
                    f"{prefix}short-id ({raw_check}) 未使用双引号包裹，"
                    '为避免 YAML 类型误解析，请统一使用双引号字符串格式（例如 short-id: "01234567"）。'
                )

    if not isinstance(value, str):
        errors.append(
            f"{prefix}short-id 必须为字符串类型（当前为 {type(value).__name__}: {value!r}），"
            "请确认未作为数字/科学计数法传入。"
        )
        return errors

    if len(value) > 16:
        errors.append(
            f"{prefix}short-id '{value}' 长度为 {len(value)}，超过 16 位上限（允许 0-16 位偶数长度十六进制）。"
        )
    if len(value) % 2 != 0:
        errors.append(
            f"{prefix}short-id '{value}' 长度为奇数位（{len(value)} 位），必须为 0-16 位偶数长度十六进制字符串。"
        )
    if not HEX_RE.match(value):
        errors.append(
            f"{prefix}short-id '{value}' 包含非十六进制字符，仅允许 [0-9a-fA-F]（0-16 位偶数长度）。"
        )

    return errors


def validate_servername(value: Any, prefix: str = "") -> list[str]:
    if not isinstance(value, str) or not value.strip():
        return [f"{prefix}servername (SNI) 不能为空，请填写纯域名（例如 www.microsoft.com）。"]

    raw = value
    if CONTROL_CHAR_RE.search(raw) or any(ch.isspace() for ch in raw):
        return [f"{prefix}servername (SNI) '{raw}' 不能包含空白或控制字符。"]

    lowered = raw.lower()
    if "://" in lowered or lowered.startswith(("http:", "https:")):
        return [
            f"{prefix}servername (SNI) '{raw}' 包含非法协议头（如 http:// 或 https://），"
            "请仅填写纯域名（例如 www.microsoft.com）。"
        ]

    if "/" in raw:
        return [
            f"{prefix}servername (SNI) '{raw}' 包含路径斜杠 '/'，请仅填写纯域名（例如 www.microsoft.com）。"
        ]

    if any(ch in raw for ch in (":", "?", "#")):
        return [
            f"{prefix}servername (SNI) '{raw}' 不能包含端口、查询参数或片段字符（: ? #），请仅填写纯域名。"
        ]

    # Must not be an IP address
    try:
        ipaddress.ip_address(raw)
        return [
            f"{prefix}servername (SNI) '{raw}' 不能为 IP 地址，必须为合法纯域名（例如 www.microsoft.com）。"
        ]
    except ValueError:
        pass

    if len(raw) > 253 or raw.startswith(".") or raw.endswith("."):
        return [f"{prefix}servername (SNI) '{raw}' 域名格式非法。"]

    labels = raw.split(".")
    if len(labels) < 2:
        return [
            f"{prefix}servername (SNI) '{raw}' 必须为完整合法域名（至少包含二级与顶级域名，例如 www.microsoft.com）。"
        ]

    for label in labels:
        if not DOMAIN_LABEL_RE.match(label):
            return [f"{prefix}servername (SNI) '{raw}' 包含非法域名标签 '{label}'。"]

    if labels[-1].isdigit() or len(labels[-1]) < 2:
        return [f"{prefix}servername (SNI) '{raw}' 顶级域名非法。"]

    return []


def validate_node(node: NodeConfig, index: int | None = None) -> list[str]:
    prefix = f"节点 #{index + 1} ({node.name or '未命名'}): " if index is not None else ""
    errors: list[str] = []
    errors.extend(validate_name(node.name, prefix=prefix))
    errors.extend(validate_server(node.server, prefix=prefix))
    _, port_errs = validate_port(node.port, prefix=prefix)
    errors.extend(port_errs)
    errors.extend(validate_uuid(node.uuid, prefix=prefix))
    errors.extend(validate_public_key(node.public_key, prefix=prefix))
    errors.extend(validate_short_id(node.short_id, prefix=prefix))
    errors.extend(validate_servername(node.servername, prefix=prefix))

    if node.flow and (CONTROL_CHAR_RE.search(node.flow) or any(ch.isspace() for ch in node.flow)):
        errors.append(f"{prefix}flow '{node.flow}' 包含非法字符。")
    if not node.client_fingerprint or any(ch.isspace() for ch in node.client_fingerprint):
        errors.append(f"{prefix}client-fingerprint '{node.client_fingerprint}' 非法。")
    if node.network != "tcp":
        errors.append(f"{prefix}network '{node.network}' 不受当前 VLESS-Reality-Vision 模式支持（应为 tcp）。")
    return errors


def validate_nodes(nodes: list[NodeConfig]) -> list[str]:
    errors: list[str] = []
    if len(nodes) < MIN_NODES or len(nodes) > MAX_NODES:
        errors.append(
            f"节点数量为 {len(nodes)}，当前仅支持单节点或双节点模式（允许 {MIN_NODES}-{MAX_NODES} 个节点）。"
        )
        return errors

    seen_names: set[str] = set()
    for idx, node in enumerate(nodes):
        errors.extend(validate_node(node, index=idx))
        if node.name in RESERVED_GROUP_NAMES:
            errors.append(
                f"节点 #{idx + 1} 名称 '{node.name}' 与保留策略组/内置策略名冲突，请更换节点名称。"
            )
        if node.name in seen_names:
            errors.append(f"节点名称 '{node.name}' 重复，单/双节点配置中每个节点名称必须唯一。")
        seen_names.add(node.name)

    return errors


# ---------------------------------------------------------------------------
# Safe Output Path Guardrail
# ---------------------------------------------------------------------------


def _norm_case(path: Path) -> str:
    s = str(path)
    return s.lower() if os.name == "nt" else s


def _is_within(child: Path, parent: Path) -> bool:
    c_parts = tuple(p.lower() if os.name == "nt" else p for p in child.parts)
    p_parts = tuple(p.lower() if os.name == "nt" else p for p in parent.parts)
    if len(c_parts) < len(p_parts):
        return False
    return c_parts[: len(p_parts)] == p_parts


def _known_clash_runtime_dirs() -> list[Path]:
    dirs: list[Path] = []
    home = Path.home()

    candidates: list[Path] = [
        home / ".config" / "clash-verge",
        home / ".config" / "clash-verge-rev",
        home / ".config" / "io.github.clash-verge-rev.clash-verge-rev",
        home / ".config" / "clash",
        home / ".config" / "mihomo",
        home / ".local" / "share" / "io.github.clash-verge-rev.clash-verge-rev",
        home / "Library" / "Application Support" / "io.github.clash-verge-rev.clash-verge-rev",
        home / "Library" / "Application Support" / "clash-verge",
        home / "Library" / "Application Support" / "clash-verge-rev",
    ]

    for env_var in ("APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_DATA_HOME"):
        raw = os.environ.get(env_var)
        if not raw:
            continue
        base = Path(raw)
        for name in (
            "io.github.clash-verge-rev.clash-verge-rev",
            "clash-verge-rev",
            "clash-verge",
            "clash",
            "mihomo",
        ):
            candidates.append(base / name)

    for candidate in candidates:
        try:
            dirs.append(candidate.expanduser().resolve(strict=False))
        except OSError:
            dirs.append(candidate)
    return dirs


def validate_safe_output_path(path: Path, label: str = "--out") -> Path:
    """Prevent overwriting host Clash Verge Rev / Clash / Mihomo runtime directories."""
    resolved = path.expanduser().resolve(strict=False)

    if resolved == resolved.parent:
        raise ValueError(f"[安全护栏] {label} 禁止指向文件系统根目录: {resolved}")

    if resolved.exists() and resolved.is_dir():
        raise ValueError(f"[安全护栏] {label} 目标是已存在的目录，请指定具体文件路径: {resolved}")

    for forbidden_dir in _known_clash_runtime_dirs():
        if _is_within(resolved, forbidden_dir):
            raise ValueError(
                f"[安全护栏] 禁止将 {label} 直接写入宿主机 Clash Verge Rev / Mihomo 运行目录: {resolved}。"
                "请先输出到安全工作目录，校验通过后再在客户端中手动导入。"
            )

    # Also block runtime directory path patterns even inside custom/simulated paths
    lower_parts = [part.lower() for part in resolved.parts]
    for idx, part in enumerate(lower_parts):
        if part in FORBIDDEN_RUNTIME_DIR_NAMES:
            raise ValueError(
                f"[安全护栏] 禁止将 {label} 直接写入 Clash Verge Rev 运行目录（命中 '{part}'）: {resolved}。"
                "请输出到普通工作目录并在客户端中手动导入。"
            )
        if part == ".config" and idx + 1 < len(lower_parts) and lower_parts[idx + 1] in FORBIDDEN_CONFIG_SUBDIRS:
            raise ValueError(
                f"[安全护栏] 禁止将 {label} 直接写入客户端配置目录（命中 '.config/{lower_parts[idx + 1]}'）: {resolved}。"
            )

    return resolved


# ---------------------------------------------------------------------------
# Input Parsers (--node and --config-json)
# ---------------------------------------------------------------------------


def _build_node_from_mapping(
    raw: dict[str, Any], index: int, *, from_json: bool = False
) -> tuple[NodeConfig | None, list[str]]:
    prefix = f"节点 #{index + 1}: "
    errors: list[str] = []

    alias_map = {
        "name": "name",
        "server": "server",
        "port": "port",
        "uuid": "uuid",
        "public-key": "public_key",
        "public_key": "public_key",
        "pbk": "public_key",
        "short-id": "short_id",
        "short_id": "short_id",
        "sid": "short_id",
        "servername": "servername",
        "sni": "servername",
        "flow": "flow",
        "client-fingerprint": "client_fingerprint",
        "client_fingerprint": "client_fingerprint",
        "fp": "client_fingerprint",
        "network": "network",
        "udp": "udp",
    }

    normalized: dict[str, Any] = {}
    for k, v in raw.items():
        canon = alias_map.get(k.strip().lower())
        if canon is None:
            errors.append(f"{prefix}未知字段 '{k}'。")
            continue
        if canon in normalized:
            errors.append(f"{prefix}字段 '{canon}' 重复指定。")
            continue
        normalized[canon] = v

    # Required keys check
    for req_key, display in (
        ("server", "server"),
        ("uuid", "uuid"),
        ("public_key", "public-key"),
        ("servername", "servername/sni"),
    ):
        if req_key not in normalized:
            errors.append(f"{prefix}缺少必填字段 '{display}'。")

    default_name = "GCP-Primary-Reality" if index == 0 else "GCP-Backup-Reality"
    name_val = normalized.get("name", default_name)
    if not isinstance(name_val, str):
        errors.append(f"{prefix}name 必须为字符串。")
        name_str = ""
    else:
        name_str = name_val.strip()

    port_raw = normalized.get("port", 443)
    port_int, port_errs = validate_port(port_raw, prefix=prefix)
    errors.extend(port_errs)

    short_id_raw = normalized.get("short_id", "")
    if from_json and not isinstance(short_id_raw, str):
        errors.append(
            f"{prefix}JSON 中 short-id 必须为字符串（禁止数字或科学计数法），当前为 {type(short_id_raw).__name__}: {short_id_raw!r}。"
        )
        short_id_str = ""
    else:
        short_id_str = str(short_id_raw) if not isinstance(short_id_raw, str) else short_id_raw

    udp_raw = normalized.get("udp", True)
    if isinstance(udp_raw, bool):
        udp_val = udp_raw
    elif isinstance(udp_raw, str) and udp_raw.lower() in ("true", "false"):
        udp_val = udp_raw.lower() == "true"
    else:
        errors.append(f"{prefix}udp 必须为布尔值 true/false。")
        udp_val = True

    if errors:
        # Also collect field-specific validation diagnostics when available
        if "server" in normalized:
            errors.extend(validate_server(normalized["server"], prefix=prefix))
        if "uuid" in normalized:
            errors.extend(validate_uuid(normalized["uuid"], prefix=prefix))
        if "public_key" in normalized:
            errors.extend(validate_public_key(normalized["public_key"], prefix=prefix))
        if "servername" in normalized:
            errors.extend(validate_servername(normalized["servername"], prefix=prefix))
        if "short_id" in normalized and isinstance(normalized["short_id"], str):
            errors.extend(validate_short_id(normalized["short_id"], prefix=prefix))
        return None, errors

    node = NodeConfig(
        name=name_str,
        server=str(normalized["server"]).strip(),
        port=port_int if port_int is not None else 443,
        uuid=str(normalized["uuid"]).strip(),
        public_key=str(normalized["public_key"]).strip(),
        short_id=short_id_str,
        servername=str(normalized["servername"]).strip(),
        flow=str(normalized.get("flow", DEFAULT_FLOW)).strip(),
        client_fingerprint=str(normalized.get("client_fingerprint", DEFAULT_FINGERPRINT)).strip(),
        network=str(normalized.get("network", DEFAULT_NETWORK)).strip(),
        udp=udp_val,
    )
    return node, []


def parse_node_spec(spec: str, index: int) -> tuple[NodeConfig | None, list[str]]:
    prefix = f"节点 #{index + 1}: "
    if not spec.strip():
        return None, [f"{prefix}--node 参数不能为空。"]

    raw_map: dict[str, str] = {}
    errors: list[str] = []
    for part in spec.split(","):
        item = part.strip()
        if not item:
            continue
        if "=" not in item:
            errors.append(f"{prefix}参数片段 '{item}' 缺少 '='，应为 key=value 格式。")
            continue
        key, val = item.split("=", 1)
        key = key.strip()
        val = val.strip()
        if not key:
            errors.append(f"{prefix}参数片段 '{item}' 键名不能为空。")
            continue
        if key in raw_map:
            errors.append(f"{prefix}键 '{key}' 在同一个 --node 参数中重复出现。")
            continue
        raw_map[key] = val

    if errors:
        return None, errors
    return _build_node_from_mapping(raw_map, index, from_json=False)


def load_nodes_from_json(json_path: Path) -> tuple[list[NodeConfig], int, list[str]]:
    if not json_path.is_file():
        return [], DEFAULT_MIXED_PORT, [f"配置文件不存在: {json_path}"]

    try:
        data = json.loads(json_path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        return [], DEFAULT_MIXED_PORT, [f"读取或解析 JSON 失败 ({json_path}): {exc}"]

    mixed_port = DEFAULT_MIXED_PORT
    if isinstance(data, list):
        raw_nodes = data
    elif isinstance(data, dict):
        raw_nodes = data.get("nodes")
        if "mixed-port" in data or "mixed_port" in data:
            mp_val = data.get("mixed-port", data.get("mixed_port"))
            mp_int, mp_errs = validate_port(mp_val, prefix="mixed-port: ")
            if mp_errs:
                return [], DEFAULT_MIXED_PORT, mp_errs
            assert mp_int is not None
            mixed_port = mp_int
    else:
        return [], DEFAULT_MIXED_PORT, ["JSON 根节点必须为节点数组 [...] 或包含 'nodes' 字段的对象。"]

    if not isinstance(raw_nodes, list):
        return [], DEFAULT_MIXED_PORT, ["JSON 中的 'nodes' 必须为节点对象数组。"]

    nodes: list[NodeConfig] = []
    errors: list[str] = []
    if len(raw_nodes) < MIN_NODES or len(raw_nodes) > MAX_NODES:
        return (
            [],
            mixed_port,
            [f"JSON 中节点数量为 {len(raw_nodes)}，仅支持 {MIN_NODES}-{MAX_NODES} 个节点。"],
        )

    for idx, entry in enumerate(raw_nodes):
        if not isinstance(entry, dict):
            errors.append(f"节点 #{idx + 1}: 必须为 JSON 对象。")
            continue
        node, node_errs = _build_node_from_mapping(entry, idx, from_json=True)
        errors.extend(node_errs)
        if node is not None:
            nodes.append(node)

    return nodes, mixed_port, errors


# ---------------------------------------------------------------------------
# YAML & vless:// Renderers
# ---------------------------------------------------------------------------


def _yaml_double_quote(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _yaml_server_scalar(server: str) -> str:
    if ":" in server:
        return _yaml_double_quote(server)
    return server


def render_clash_yaml(nodes: list[NodeConfig], *, mixed_port: int = DEFAULT_MIXED_PORT) -> str:
    lines: list[str] = [
        "# Generated by scripts/build_clash_profile.py (Clash Verge Rev / Mihomo)",
        f"mixed-port: {mixed_port}",
        "allow-lan: false",
        "mode: rule",
        "log-level: info",
        "ipv6: false",
        "unified-delay: true",
        "tcp-concurrent: true",
        "",
        "dns:",
        "  enable: true",
        "  ipv6: false",
        "  enhanced-mode: fake-ip",
        "  fake-ip-range: 198.18.0.1/16",
        "  default-nameserver:",
        "    - 223.5.5.5",
        "    - 119.29.29.29",
        "  nameserver:",
        "    - https://dns.alidns.com/dns-query",
        "    - https://doh.pub/dns-query",
        "  fallback:",
        "    - https://1.1.1.1/dns-query",
        "    - https://8.8.8.8/dns-query",
        "  fallback-filter:",
        "    geoip: true",
        "    geoip-code: CN",
        "",
        "proxies:",
    ]

    for idx, node in enumerate(nodes):
        if idx > 0:
            lines.append("")
        lines.extend(
            [
                f"  - name: {_yaml_double_quote(node.name)}",
                "    type: vless",
                f"    server: {_yaml_server_scalar(node.server)}",
                f"    port: {node.port}",
                f"    uuid: {node.uuid}",
                f"    network: {node.network}",
                "    tls: true",
                f"    udp: {'true' if node.udp else 'false'}",
                f"    flow: {node.flow}",
                f"    servername: {node.servername}",
                f"    client-fingerprint: {node.client_fingerprint}",
                "    reality-opts:",
                f"      public-key: {node.public_key}",
                f"      short-id: {_yaml_double_quote(node.short_id)}",
            ]
        )

    node_names = [node.name for node in nodes]

    lines.extend(
        [
            "",
            "proxy-groups:",
            '  - name: "PROXY"',
            "    type: select",
            "    proxies:",
            '      - "Fallback"',
            '      - "Auto"',
        ]
    )
    for name in node_names:
        lines.append(f"      - {_yaml_double_quote(name)}")
    lines.append('      - "DIRECT"')

    lines.extend(
        [
            "",
            '  - name: "Fallback"',
            "    type: fallback",
            '    url: "https://www.gstatic.com/generate_204"',
            "    interval: 120",
            "    timeout: 5000",
            "    proxies:",
        ]
    )
    for name in node_names:
        lines.append(f"      - {_yaml_double_quote(name)}")

    lines.extend(
        [
            "",
            '  - name: "Auto"',
            "    type: url-test",
            '    url: "https://www.gstatic.com/generate_204"',
            "    interval: 300",
            "    tolerance: 50",
            "    proxies:",
        ]
    )
    for name in node_names:
        lines.append(f"      - {_yaml_double_quote(name)}")

    lines.extend(
        [
            "",
            "rules:",
            "  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "  - IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "  - GEOIP,CN,DIRECT",
            "  - MATCH,PROXY",
            "",
        ]
    )

    return "\n".join(lines)


def render_vless_uri(node: NodeConfig) -> str:
    host = f"[{node.server}]" if ":" in node.server else node.server
    params = [
        ("encryption", "none"),
        ("flow", node.flow),
        ("security", "reality"),
        ("sni", node.servername),
        ("fp", node.client_fingerprint),
        ("pbk", node.public_key),
        ("sid", node.short_id),
        ("type", node.network),
    ]
    query = urlencode(params)
    fragment = quote(node.name, safe="-_.~")
    return f"vless://{node.uuid}@{host}:{node.port}?{query}#{fragment}"


# ---------------------------------------------------------------------------
# Pure Standard-Library Clash YAML Parser & Validator (--validate-only)
# ---------------------------------------------------------------------------


def _strip_inline_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "#" and (idx == 0 or line[idx - 1] in (" ", "\t")):
            return line[:idx]
    return line


def _parse_scalar(raw: str, line_no: int) -> tuple[ParsedScalar | None, str | None]:
    s = raw.strip()
    if not s:
        return ParsedScalar(value="", raw="", quote_style="unquoted", line_no=line_no), None

    if s.startswith('"'):
        if len(s) < 2 or not s.endswith('"'):
            return None, f"第 {line_no} 行存在未闭合的双引号字符串: {s}"
        try:
            unescaped = json.loads(s)
        except json.JSONDecodeError:
            # Fall back to basic YAML double-quote unescaping
            inner = s[1:-1]
            unescaped = inner.replace('\\"', '"').replace("\\\\", "\\")
        if not isinstance(unescaped, str):
            return None, f"第 {line_no} 行双引号字符串解析失败: {s}"
        return ParsedScalar(value=unescaped, raw=s, quote_style="double", line_no=line_no), None

    if s.startswith("'"):
        if len(s) < 2 or not s.endswith("'"):
            return None, f"第 {line_no} 行存在未闭合的单引号字符串: {s}"
        unescaped = s[1:-1].replace("''", "'")
        return ParsedScalar(value=unescaped, raw=s, quote_style="single", line_no=line_no), None

    return ParsedScalar(value=s, raw=s, quote_style="unquoted", line_no=line_no), None


def _split_key_value(text: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(text):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == ":" and (idx + 1 == len(text) or text[idx + 1] in (" ", "\t")):
            raw_key = text[:idx].strip()
            raw_val = text[idx + 1 :].strip()
            if (raw_key.startswith('"') and raw_key.endswith('"')) or (
                raw_key.startswith("'") and raw_key.endswith("'")
            ):
                raw_key = raw_key[1:-1]
            if not raw_key:
                return None
            return raw_key, raw_val
    return None


def _split_flow_items(inner: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for ch in inner:
        if in_double:
            buf.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
        elif ch == "'":
            in_single = True
            buf.append(ch)
        elif ch in "{[":
            depth += 1
            buf.append(ch)
        elif ch in "}]":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            items.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _parse_flow_list(raw: str, line_no: int) -> tuple[list[ParsedScalar], list[str]]:
    s = raw.strip()
    if not (s.startswith("[") and s.endswith("]")):
        return [], [f"第 {line_no} 行列表格式非法: {s}"]
    inner = s[1:-1].strip()
    if not inner:
        return [], []
    scalars: list[ParsedScalar] = []
    errors: list[str] = []
    for item in _split_flow_items(inner):
        sc, err = _parse_scalar(item, line_no)
        if err:
            errors.append(err)
        elif sc is not None:
            scalars.append(sc)
    return scalars, errors


def _parse_flow_mapping(raw: str, line_no: int) -> tuple[dict[str, Any], list[str]]:
    s = raw.strip()
    if not (s.startswith("{") and s.endswith("}")):
        return {}, [f"第 {line_no} 行内联映射格式非法: {s}"]
    inner = s[1:-1].strip()
    result: dict[str, Any] = {}
    errors: list[str] = []
    if not inner:
        return result, errors
    for part in _split_flow_items(inner):
        kv = _split_key_value(part)
        if kv is None:
            errors.append(f"第 {line_no} 行内联映射项格式非法: {part}")
            continue
        k, v = kv
        if k in result:
            errors.append(f"第 {line_no} 行内联映射中存在重复键 '{k}'。")
            continue
        if v.startswith("{") and v.endswith("}"):
            nested, nested_errs = _parse_flow_mapping(v, line_no)
            errors.extend(nested_errs)
            result[k] = nested
        elif v.startswith("[") and v.endswith("]"):
            seq, seq_errs = _parse_flow_list(v, line_no)
            errors.extend(seq_errs)
            result[k] = seq
        else:
            sc, err = _parse_scalar(v, line_no)
            if err:
                errors.append(err)
            elif sc is not None:
                result[k] = sc
    return result, errors


def _preprocess_yaml_lines(text: str) -> tuple[list[tuple[int, int, str]], list[str]]:
    """Return list of (line_no, indent, stripped_content) and syntax errors."""
    lines_out: list[tuple[int, int, str]] = []
    errors: list[str] = []
    raw_lines = text.splitlines()
    for idx, raw_line in enumerate(raw_lines, start=1):
        line = raw_line
        if idx == 1 and line.startswith("\ufeff"):
            line = line[1:]
        # Check leading indentation for tabs before stripping comments
        leading = line[: len(line) - len(line.lstrip(" \t"))]
        no_comment = _strip_inline_comment(line).rstrip()
        if not no_comment.strip():
            continue
        if "\t" in leading:
            errors.append(f"第 {idx} 行缩进包含 Tab 字符，YAML 规范禁止使用 Tab 缩进，请改为空格。")
            continue
        indent = len(no_comment) - len(no_comment.lstrip(" "))
        lines_out.append((idx, indent, no_comment.lstrip(" ")))
    return lines_out, errors


def _parse_block_sequence_of_mappings(
    tokens: list[tuple[int, int, str]], start_idx: int, section_indent: int
) -> tuple[list[tuple[int, dict[str, Any]]], int, list[str]]:
    items: list[tuple[int, dict[str, Any]]] = []
    errors: list[str] = []
    i = start_idx
    n = len(tokens)

    while i < n:
        line_no, indent, content = tokens[i]
        # New sibling/top-level key ends this section
        if indent <= section_indent and not content.startswith("-"):
            break

        if not (content == "-" or content.startswith("- ")):
            errors.append(f"第 {line_no} 行期望以 '- ' 开头的列表项，实际为: {content}")
            i += 1
            continue

        item_indent = indent
        item_line = line_no
        item_dict: dict[str, Any] = {}
        after_dash = content[1:].strip()
        i += 1

        # Flow mapping on '- { ... }'
        if after_dash.startswith("{"):
            parsed_map, map_errs = _parse_flow_mapping(after_dash, item_line)
            errors.extend(map_errs)
            item_dict.update(parsed_map)
            items.append((item_line, item_dict))
            continue

        if after_dash:
            kv = _split_key_value(after_dash)
            if kv is None:
                errors.append(f"第 {item_line} 行列表项缺少有效键值分隔符 ':': {after_dash}")
            else:
                k, v = kv
                if v:
                    if v.startswith("{"):
                        nested_m, nested_errs = _parse_flow_mapping(v, item_line)
                        errors.extend(nested_errs)
                        item_dict[k] = nested_m
                    elif v.startswith("["):
                        nested_l, nested_errs = _parse_flow_list(v, item_line)
                        errors.extend(nested_errs)
                        item_dict[k] = nested_l
                    else:
                        sc, err = _parse_scalar(v, item_line)
                        if err:
                            errors.append(err)
                        elif sc is not None:
                            item_dict[k] = sc
                else:
                    # Nested block immediately under first key (rare, handle cleanly)
                    child_val, i, child_errs = _parse_nested_block(tokens, i, item_indent + 2)
                    errors.extend(child_errs)
                    item_dict[k] = child_val

        # Parse remaining keys belonging to this mapping item
        while i < n:
            c_line, c_indent, c_content = tokens[i]
            if c_indent < item_indent:
                break
            if c_indent == item_indent and (c_content == "-" or c_content.startswith("- ")):
                break
            if c_indent <= section_indent and not c_content.startswith("-"):
                break

            kv = _split_key_value(c_content)
            if kv is None:
                errors.append(f"第 {c_line} 行无法解析键值对: {c_content}")
                i += 1
                continue

            k, v = kv
            i += 1
            if k in item_dict:
                errors.append(f"第 {c_line} 行映射中存在重复键 '{k}'。")
            if v:
                if v.startswith("{"):
                    nested_m, nested_errs = _parse_flow_mapping(v, c_line)
                    errors.extend(nested_errs)
                    item_dict[k] = nested_m
                elif v.startswith("["):
                    nested_l, nested_errs = _parse_flow_list(v, c_line)
                    errors.extend(nested_errs)
                    item_dict[k] = nested_l
                else:
                    sc, err = _parse_scalar(v, c_line)
                    if err:
                        errors.append(err)
                    elif sc is not None:
                        item_dict[k] = sc
            else:
                child_val, i, child_errs = _parse_nested_block(tokens, i, c_indent)
                errors.extend(child_errs)
                item_dict[k] = child_val

        items.append((item_line, item_dict))

    return items, i, errors


def _parse_nested_block(
    tokens: list[tuple[int, int, str]], start_idx: int, parent_indent: int
) -> tuple[Any, int, list[str]]:
    """Parse either a nested block sequence or a nested block mapping."""
    errors: list[str] = []
    n = len(tokens)
    if start_idx >= n:
        return {}, start_idx, errors

    first_line, first_indent, first_content = tokens[start_idx]
    # YAML allows sequence '-' at indent == parent_indent or indent > parent_indent
    if first_indent >= parent_indent and (first_content == "-" or first_content.startswith("- ")):
        seq: list[ParsedScalar] = []
        seq_indent = first_indent
        i = start_idx
        while i < n:
            lno, ind, content = tokens[i]
            if ind < seq_indent:
                break
            if ind == seq_indent and not (content == "-" or content.startswith("- ")):
                break
            if ind > seq_indent:
                errors.append(f"第 {lno} 行列表缩进不一致: {content}")
                i += 1
                continue
            item_raw = content[1:].strip()
            sc, err = _parse_scalar(item_raw, lno)
            if err:
                errors.append(err)
            elif sc is not None:
                seq.append(sc)
            i += 1
        return seq, i, errors

    if first_indent <= parent_indent:
        return {}, start_idx, errors

    # Nested mapping
    mapping: dict[str, Any] = {}
    map_indent = first_indent
    i = start_idx
    while i < n:
        lno, ind, content = tokens[i]
        if ind < map_indent:
            break
        if ind > map_indent:
            errors.append(f"第 {lno} 行嵌套映射缩进异常: {content}")
            i += 1
            continue
        kv = _split_key_value(content)
        if kv is None:
            errors.append(f"第 {lno} 行嵌套映射缺少有效 ':': {content}")
            i += 1
            continue
        k, v = kv
        i += 1
        if k in mapping:
            errors.append(f"第 {lno} 行嵌套映射中存在重复键 '{k}'。")
        if v:
            sc, err = _parse_scalar(v, lno)
            if err:
                errors.append(err)
            elif sc is not None:
                mapping[k] = sc
        else:
            nested_val, i, nested_errs = _parse_nested_block(tokens, i, ind)
            errors.extend(nested_errs)
            mapping[k] = nested_val

    return mapping, i, errors


def _parse_block_sequence_of_scalars(
    tokens: list[tuple[int, int, str]], start_idx: int, section_indent: int
) -> tuple[list[ParsedScalar], int, list[str]]:
    items: list[ParsedScalar] = []
    errors: list[str] = []
    i = start_idx
    n = len(tokens)
    while i < n:
        lno, ind, content = tokens[i]
        if ind <= section_indent and not (content == "-" or content.startswith("- ")):
            break
        if not (content == "-" or content.startswith("- ")):
            errors.append(f"第 {lno} 行 rules 列表项应以 '- ' 开头: {content}")
            i += 1
            continue
        raw_item = content[1:].strip()
        sc, err = _parse_scalar(raw_item, lno)
        if err:
            errors.append(err)
        elif sc is not None:
            items.append(sc)
        i += 1
    return items, i, errors


def _detect_group_cycles(group_edges: dict[str, list[str]]) -> list[str]:
    errors: list[str] = []
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    reported_cycles: set[tuple[str, ...]] = set()

    def dfs(node: str, stack: list[str]) -> None:
        state[node] = 1
        stack.append(node)
        for nxt in group_edges.get(node, []):
            if nxt not in group_edges:
                continue
            nxt_state = state.get(nxt, 0)
            if nxt_state == 1:
                cycle_start = stack.index(nxt)
                cycle = tuple(stack[cycle_start:] + [nxt])
                if cycle not in reported_cycles:
                    reported_cycles.add(cycle)
                    errors.append(f"proxy-groups 存在循环引用: {' -> '.join(cycle)}。")
            elif nxt_state == 0:
                dfs(nxt, stack)
        stack.pop()
        state[node] = 2

    for gname in group_edges:
        if state.get(gname, 0) == 0:
            dfs(gname, [])
    return errors


def validate_clash_yaml_text(
    text: str, source_name: str = "<input>"
) -> tuple[list[str], dict[str, int]]:
    """Validate Clash Verge Rev / Mihomo YAML text using pure Python stdlib.

    Returns (errors, stats) where stats has keys 'proxies' and 'proxy_groups'.
    """
    if not text.strip():
        return [f"配置文件 {source_name} 为空。"], {"proxies": 0, "proxy_groups": 0}

    tokens, errors = _preprocess_yaml_lines(text)
    if not tokens:
        return errors or [f"配置文件 {source_name} 不包含有效 YAML 内容。"], {
            "proxies": 0,
            "proxy_groups": 0,
        }

    proxies: list[tuple[int, dict[str, Any]]] | None = None
    proxy_groups: list[tuple[int, dict[str, Any]]] | None = None
    rules: list[ParsedScalar] | None = None

    i = 0
    n = len(tokens)
    while i < n:
        lno, ind, content = tokens[i]
        if ind != 0:
            errors.append(f"第 {lno} 行意外的顶层缩进（缩进 {ind} 空格）: {content}")
            i += 1
            continue

        kv = _split_key_value(content)
        if kv is None:
            errors.append(f"第 {lno} 行顶层语句缺少有效 ':': {content}")
            i += 1
            continue

        key, val = kv
        i += 1

        if key == "proxies":
            if val:
                if val.startswith("["):
                    # Support empty [] or inline flow list
                    if val.strip() == "[]":
                        proxies = []
                    else:
                        errors.append(f"第 {lno} 行 proxies 建议使用标准块级列表格式。")
                        proxies = []
                else:
                    errors.append(f"第 {lno} 行 proxies 必须为节点列表。")
                    proxies = []
            else:
                proxies, i, p_errs = _parse_block_sequence_of_mappings(tokens, i, 0)
                errors.extend(p_errs)
        elif key == "proxy-groups":
            if val:
                if val.strip() == "[]":
                    proxy_groups = []
                else:
                    errors.append(f"第 {lno} 行 proxy-groups 必须为策略组列表。")
                    proxy_groups = []
            else:
                proxy_groups, i, g_errs = _parse_block_sequence_of_mappings(tokens, i, 0)
                errors.extend(g_errs)
        elif key == "rules":
            if val:
                if val.strip() == "[]":
                    rules = []
                else:
                    errors.append(f"第 {lno} 行 rules 必须为规则列表。")
                    rules = []
            else:
                rules, i, r_errs = _parse_block_sequence_of_scalars(tokens, i, 0)
                errors.extend(r_errs)
        else:
            if key == "mixed-port" and val:
                sc, err = _parse_scalar(val, lno)
                if err:
                    errors.append(err)
                elif sc is not None:
                    _, mp_errs = validate_port(sc.value, prefix=f"第 {lno} 行 mixed-port: ")
                    errors.extend(mp_errs)
            # Skip indented body of other top-level sections (e.g., dns:)
            while i < n and tokens[i][1] > 0:
                i += 1

    # Validate proxies
    proxy_names: dict[str, int] = {}
    if proxies is None:
        errors.append("缺少顶层 'proxies' 节点配置段。")
    elif len(proxies) == 0:
        errors.append("'proxies' 不能为空，至少需要 1 个代理节点。")
    else:
        for idx, (item_line, proxy) in enumerate(proxies):
            name_field = proxy.get("name")
            if not isinstance(name_field, ParsedScalar) or not name_field.value.strip():
                errors.append(f"第 {item_line} 行代理节点 #{idx + 1} 缺少有效的 'name' 字段。")
                p_label = f"第 {item_line} 行节点 #{idx + 1}: "
                p_name = ""
            else:
                p_name = name_field.value.strip()
                p_label = f"节点 '{p_name}' (第 {item_line} 行): "
                if p_name in proxy_names:
                    errors.append(
                        f"第 {name_field.line_no} 行节点名称 '{p_name}' 与第 {proxy_names[p_name]} 行重复。"
                    )
                else:
                    proxy_names[p_name] = name_field.line_no

            type_field = proxy.get("type")
            if not isinstance(type_field, ParsedScalar) or not type_field.value.strip():
                errors.append(f"{p_label}缺少 'type' 字段。")
                continue

            p_type = type_field.value.strip().lower()
            is_vless_reality = p_type == "vless" or "reality-opts" in proxy
            if not is_vless_reality:
                continue

            # Validate server
            server_field = proxy.get("server")
            if not isinstance(server_field, ParsedScalar):
                errors.append(f"{p_label}缺少 'server' 字段。")
            else:
                errors.extend(
                    validate_server(
                        server_field.value,
                        prefix=f"第 {server_field.line_no} 行 ({p_name or '节点'}): ",
                    )
                )

            # Validate port
            port_field = proxy.get("port")
            if not isinstance(port_field, ParsedScalar):
                errors.append(f"{p_label}缺少 'port' 字段。")
            else:
                _, port_errs = validate_port(
                    port_field.value,
                    prefix=f"第 {port_field.line_no} 行 ({p_name or '节点'}): ",
                )
                errors.extend(port_errs)

            # Validate uuid
            uuid_field = proxy.get("uuid")
            if not isinstance(uuid_field, ParsedScalar):
                errors.append(f"{p_label}缺少 'uuid' 字段。")
            else:
                errors.extend(
                    validate_uuid(
                        uuid_field.value,
                        prefix=f"第 {uuid_field.line_no} 行 ({p_name or '节点'}): ",
                    )
                )

            # Validate tls (Reality requires tls: true)
            tls_field = proxy.get("tls")
            if isinstance(tls_field, ParsedScalar) and tls_field.value.strip().lower() != "true":
                errors.append(
                    f"第 {tls_field.line_no} 行 ({p_name or '节点'}): VLESS+Reality 节点必须设置 tls: true。"
                )

            # Validate servername (SNI)
            sni_field = proxy.get("servername") or proxy.get("sni")
            if not isinstance(sni_field, ParsedScalar):
                errors.append(f"{p_label}缺少 'servername' (SNI) 字段。")
            else:
                errors.extend(
                    validate_servername(
                        sni_field.value,
                        prefix=f"第 {sni_field.line_no} 行 ({p_name or '节点'}): ",
                    )
                )

            # Validate reality-opts
            reality_opts = proxy.get("reality-opts")
            if not isinstance(reality_opts, dict):
                errors.append(f"{p_label}缺少 'reality-opts' 映射配置段。")
            else:
                pbk_field = reality_opts.get("public-key")
                if not isinstance(pbk_field, ParsedScalar):
                    errors.append(f"{p_label}reality-opts 缺少 'public-key' 字段。")
                else:
                    errors.extend(
                        validate_public_key(
                            pbk_field.value,
                            prefix=f"第 {pbk_field.line_no} 行 ({p_name or '节点'}): ",
                        )
                    )

                sid_field = reality_opts.get("short-id")
                if "short-id" not in reality_opts:
                    errors.append(f"{p_label}reality-opts 缺少 'short-id' 字段。")
                elif not isinstance(sid_field, ParsedScalar):
                    errors.append(
                        f'{p_label}reality-opts 的 \'short-id\' 值为空或未加双引号，如需留空请写为 short-id: ""。'
                    )
                else:
                    errors.extend(
                        validate_short_id(
                            sid_field.value,
                            quote_style=sid_field.quote_style,
                            raw_value=sid_field.raw,
                            prefix=f"第 {sid_field.line_no} 行 ({p_name or '节点'}): ",
                        )
                    )

    # Validate proxy-groups & reference integrity
    group_names: dict[str, int] = {}
    if proxy_groups is None:
        errors.append("缺少顶层 'proxy-groups' 策略组配置段。")
    elif len(proxy_groups) == 0:
        errors.append("'proxy-groups' 不能为空，至少需要 1 个策略组。")
    else:
        for idx, (g_line, grp) in enumerate(proxy_groups):
            g_name_field = grp.get("name")
            if not isinstance(g_name_field, ParsedScalar) or not g_name_field.value.strip():
                errors.append(f"第 {g_line} 行策略组 #{idx + 1} 缺少有效的 'name' 字段。")
                continue
            g_name = g_name_field.value.strip()
            if g_name in group_names:
                errors.append(
                    f"第 {g_name_field.line_no} 行策略组名称 '{g_name}' 与第 {group_names[g_name]} 行重复。"
                )
            elif g_name in proxy_names:
                errors.append(
                    f"第 {g_name_field.line_no} 行策略组名称 '{g_name}' 与节点名称冲突。"
                )
            elif g_name in BUILTIN_POLICIES:
                errors.append(
                    f"第 {g_name_field.line_no} 行策略组名称 '{g_name}' 与内置策略名冲突。"
                )
            else:
                group_names[g_name] = g_name_field.line_no

        valid_targets = set(proxy_names) | set(group_names) | BUILTIN_POLICIES
        group_edges: dict[str, list[str]] = {}

        for idx, (g_line, grp) in enumerate(proxy_groups):
            g_name_field = grp.get("name")
            g_name = g_name_field.value.strip() if isinstance(g_name_field, ParsedScalar) else f"#{idx + 1}"

            g_type_field = grp.get("type")
            if not isinstance(g_type_field, ParsedScalar) or not g_type_field.value.strip():
                errors.append(f"第 {g_line} 行策略组 '{g_name}' 缺少 'type' 字段。")
            else:
                g_type = g_type_field.value.strip().lower()
                if g_type not in VALID_GROUP_TYPES:
                    errors.append(
                        f"第 {g_type_field.line_no} 行策略组 '{g_name}' 的 type '{g_type}' 非法，"
                        f"允许值: {', '.join(sorted(VALID_GROUP_TYPES))}。"
                    )

            g_proxies = grp.get("proxies")
            if not isinstance(g_proxies, list) or len(g_proxies) == 0:
                errors.append(f"第 {g_line} 行策略组 '{g_name}' 缺少非空的 'proxies' 引用列表。")
                continue

            edges: list[str] = []
            for ref in g_proxies:
                if not isinstance(ref, ParsedScalar) or not ref.value.strip():
                    errors.append(f"第 {g_line} 行策略组 '{g_name}' 包含空引用项。")
                    continue
                target = ref.value.strip()
                if target == g_name:
                    errors.append(f"第 {ref.line_no} 行策略组 '{g_name}' 禁止引用自身。")
                elif target not in valid_targets:
                    errors.append(
                        f"第 {ref.line_no} 行策略组 '{g_name}' 引用了未定义的节点或策略组 '{target}'。"
                    )
                elif target in group_names:
                    edges.append(target)
            group_edges[g_name] = edges

        errors.extend(_detect_group_cycles(group_edges))

        # Validate rules target references if rules section exists
        if rules:
            for rule_sc in rules:
                parts = [p.strip() for p in rule_sc.value.split(",")]
                if len(parts) < 2:
                    errors.append(f"第 {rule_sc.line_no} 行规则格式非法: '{rule_sc.value}'。")
                    continue
                rule_type = parts[0].upper()
                if rule_type == "MATCH":
                    target = parts[1]
                else:
                    # Standard Clash rule: TYPE,ARG,TARGET[,no-resolve]
                    if len(parts) < 3:
                        errors.append(f"第 {rule_sc.line_no} 行规则缺少目标策略: '{rule_sc.value}'。")
                        continue
                    target = parts[2]
                if target not in valid_targets:
                    errors.append(
                        f"第 {rule_sc.line_no} 行规则 '{rule_sc.value}' 引用了未定义的策略目标 '{target}'。"
                    )

    stats = {
        "proxies": len(proxies) if proxies else 0,
        "proxy_groups": len(proxy_groups) if proxy_groups else 0,
    }
    return errors, stats


def validate_clash_yaml_file(path: Path) -> tuple[list[str], dict[str, int]]:
    if not path.is_file():
        return [f"待校验文件不存在: {path}"], {"proxies": 0, "proxy_groups": 0}
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [f"无法读取文件 {path}: {exc}"], {"proxies": 0, "proxy_groups": 0}
    return validate_clash_yaml_text(text, source_name=str(path))


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="build_clash_profile.py",
        description=(
            "纯 Python 3.12 标准库 Clash Verge Rev (Mihomo) VLESS+Reality 配置生成与强校验工具。"
        ),
    )
    parser.add_argument(
        "--node",
        action="append",
        dest="nodes",
        metavar="SPEC",
        help=(
            "节点参数（可重复传入 1-2 次），格式: "
            '"name=GCP-US,server=203.0.113.10,port=443,uuid=...,public-key=...,short-id=01234567,sni=www.microsoft.com"'
        ),
    )
    parser.add_argument(
        "--config-json",
        type=Path,
        metavar="JSON_PATH",
        help="从 JSON 文件读取 1-2 个节点配置（支持节点数组或含 nodes 字段的对象）。",
    )
    parser.add_argument(
        "--out",
        "-o",
        type=Path,
        metavar="YAML_PATH",
        help="生成的 Clash Verge Rev YAML 输出路径（不传则输出到终端标准输出）。",
    )
    parser.add_argument(
        "--vless-out",
        "--uri-out",
        dest="vless_out",
        type=Path,
        metavar="TXT_PATH",
        help="将生成的手机端 vless:// 分享链接写入指定文件（每行一条）。",
    )
    parser.add_argument(
        "--print-vless",
        "--export-uri",
        dest="print_vless",
        action="store_true",
        help="在终端标准输出打印生成的 vless:// 分享链接（兼容 Shadowrocket / v2rayNG）。",
    )
    parser.add_argument(
        "--mixed-port",
        type=int,
        default=None,
        help=f"本地 mixed-port 监听端口（默认: {DEFAULT_MIXED_PORT}）。",
    )
    parser.add_argument(
        "--validate-only",
        type=Path,
        metavar="YAML_PATH",
        help="仅校验现有 Clash YAML 文件（不生成配置），发现错误时逐条输出诊断并以非零退出码退出。",
    )

    primary_group = parser.add_argument_group("直接参数模式 - 主节点 (Primary Node)")
    primary_group.add_argument("--name", dest="primary_name", help="主节点名称（默认: GCP-Primary-Reality）。")
    primary_group.add_argument("--server", dest="primary_server", help="主节点 IP 或域名。")
    primary_group.add_argument("--port", dest="primary_port", help="主节点端口（1-65535，默认: 443）。")
    primary_group.add_argument("--uuid", dest="primary_uuid", help="主节点 VLESS UUID。")
    primary_group.add_argument(
        "--public-key", "--pbk", dest="primary_public_key", help="主节点 Reality 43 位 Base64URL 公钥。"
    )
    primary_group.add_argument(
        "--short-id", "--sid", dest="primary_short_id", help='主节点 Reality short-id（0-16 位偶数长度十六进制，默认: ""）。'
    )
    primary_group.add_argument(
        "--servername", "--sni", dest="primary_servername", help="主节点 Reality SNI 伪装域名（纯域名）。"
    )
    primary_group.add_argument("--flow", dest="primary_flow", help=f"主节点 flow（默认: {DEFAULT_FLOW}）。")
    primary_group.add_argument(
        "--client-fingerprint",
        "--fp",
        dest="primary_fp",
        help=f"主节点 uTLS 指纹（默认: {DEFAULT_FINGERPRINT}）。",
    )

    backup_group = parser.add_argument_group("直接参数模式 - 备用节点 (Optional Backup Node)")
    backup_group.add_argument("--backup-name", dest="backup_name", help="备用节点名称（默认: GCP-Backup-Reality）。")
    backup_group.add_argument("--backup-server", dest="backup_server", help="备用节点 IP 或域名。")
    backup_group.add_argument("--backup-port", dest="backup_port", help="备用节点端口（1-65535，默认: 443）。")
    backup_group.add_argument("--backup-uuid", dest="backup_uuid", help="备用节点 VLESS UUID。")
    backup_group.add_argument(
        "--backup-public-key",
        "--backup-pbk",
        dest="backup_public_key",
        help="备用节点 Reality 43 位 Base64URL 公钥。",
    )
    backup_group.add_argument(
        "--backup-short-id",
        "--backup-sid",
        dest="backup_short_id",
        help='备用节点 Reality short-id（0-16 位偶数长度十六进制，默认: ""）。',
    )
    backup_group.add_argument(
        "--backup-servername",
        "--backup-sni",
        dest="backup_servername",
        help="备用节点 Reality SNI 伪装域名（纯域名）。",
    )
    backup_group.add_argument("--backup-flow", dest="backup_flow", help=f"备用节点 flow（默认: {DEFAULT_FLOW}）。")
    backup_group.add_argument(
        "--backup-client-fingerprint",
        "--backup-fp",
        dest="backup_fp",
        help=f"备用节点 uTLS 指纹（默认: {DEFAULT_FINGERPRINT}）。",
    )
    return parser


def _extract_direct_flag_mappings(args: argparse.Namespace) -> tuple[dict[str, Any], dict[str, Any]]:
    primary_fields = (
        ("name", args.primary_name),
        ("server", args.primary_server),
        ("port", args.primary_port),
        ("uuid", args.primary_uuid),
        ("public-key", args.primary_public_key),
        ("short-id", args.primary_short_id),
        ("servername", args.primary_servername),
        ("flow", args.primary_flow),
        ("client-fingerprint", args.primary_fp),
    )
    backup_fields = (
        ("name", args.backup_name),
        ("server", args.backup_server),
        ("port", args.backup_port),
        ("uuid", args.backup_uuid),
        ("public-key", args.backup_public_key),
        ("short-id", args.backup_short_id),
        ("servername", args.backup_servername),
        ("flow", args.backup_flow),
        ("client-fingerprint", args.backup_fp),
    )
    primary_map = {k: v for k, v in primary_fields if v is not None}
    backup_map = {k: v for k, v in backup_fields if v is not None}
    return primary_map, backup_map


def _print_errors(errors: list[str]) -> None:
    print(f"[ERROR] 共发现 {len(errors)} 处配置错误：", file=sys.stderr)
    for idx, err in enumerate(errors, start=1):
        print(f"  {idx}. {err}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    primary_map, backup_map = _extract_direct_flag_mappings(args)
    has_direct_flags = bool(primary_map or backup_map)

    # Mode 1: --validate-only
    if args.validate_only is not None:
        if args.nodes or args.config_json or has_direct_flags:
            _print_errors(["--validate-only 不能与 --node、--config-json 或直接节点参数同时使用。"])
            return 1
        errors, stats = validate_clash_yaml_file(args.validate_only)
        if errors:
            _print_errors(errors)
            return 1
        print(
            f"[OK] 校验通过: {args.validate_only} "
            f"(节点数: {stats['proxies']}, 策略组数: {stats['proxy_groups']})"
        )
        return 0

    # Mode 2: Generate profile
    selected_modes = sum(bool(x) for x in (args.nodes, args.config_json, has_direct_flags))
    if selected_modes > 1:
        _print_errors(["--node、--config-json 与直接节点参数（--server/--uuid 等）不能混用，请仅选择一种输入方式。"])
        return 1

    if selected_modes == 0:
        parser.print_help(sys.stderr)
        _print_errors(["请通过 --node / --config-json / 直接节点参数生成配置，或通过 --validate-only 校验 YAML。"])
        return 1

    mixed_port = DEFAULT_MIXED_PORT
    nodes: list[NodeConfig] = []
    errors: list[str] = []

    if args.config_json is not None:
        nodes, json_mixed_port, load_errs = load_nodes_from_json(args.config_json)
        errors.extend(load_errs)
        mixed_port = json_mixed_port
    elif has_direct_flags:
        raw_maps = [primary_map]
        if backup_map:
            raw_maps.append(backup_map)
        for idx, raw_map in enumerate(raw_maps):
            node, map_errs = _build_node_from_mapping(raw_map, idx, from_json=False)
            errors.extend(map_errs)
            if node is not None:
                nodes.append(node)
    else:
        raw_specs: list[str] = args.nodes or []
        if len(raw_specs) < MIN_NODES or len(raw_specs) > MAX_NODES:
            _print_errors(
                [f"传入了 {len(raw_specs)} 个 --node 参数，当前仅支持 {MIN_NODES}-{MAX_NODES} 个节点。"]
            )
            return 1
        for idx, spec in enumerate(raw_specs):
            node, spec_errs = parse_node_spec(spec, idx)
            errors.extend(spec_errs)
            if node is not None:
                nodes.append(node)

    if args.mixed_port is not None:
        mp_int, mp_errs = validate_port(args.mixed_port, prefix="--mixed-port: ")
        errors.extend(mp_errs)
        if mp_int is not None:
            mixed_port = mp_int

    if not errors:
        errors.extend(validate_nodes(nodes))

    if errors:
        _print_errors(errors)
        return 1

    # Validate ALL output paths before writing anything (atomic safety guardrail)
    safe_out_path: Path | None = None
    safe_vless_path: Path | None = None
    try:
        if args.out is not None:
            safe_out_path = validate_safe_output_path(args.out, label="--out")
        if args.vless_out is not None:
            safe_vless_path = validate_safe_output_path(args.vless_out, label="--vless-out")
    except ValueError as exc:
        _print_errors([str(exc)])
        return 1

    yaml_text = render_clash_yaml(nodes, mixed_port=mixed_port)

    # Self-verify rendered YAML before writing
    self_errs, _ = validate_clash_yaml_text(yaml_text, source_name="<generated>")
    if self_errs:
        _print_errors(["内部自检失败，生成的 YAML 未通过强校验："] + self_errs)
        return 1

    vless_links = [render_vless_uri(node) for node in nodes]
    vless_text = "\n".join(vless_links) + "\n"

    if safe_out_path is not None:
        safe_out_path.parent.mkdir(parents=True, exist_ok=True)
        safe_out_path.write_text(yaml_text, encoding="utf-8", newline="\n")

    if safe_vless_path is not None:
        safe_vless_path.parent.mkdir(parents=True, exist_ok=True)
        safe_vless_path.write_text(vless_text, encoding="utf-8", newline="\n")

    if args.print_vless:
        sys.stdout.write(vless_text)
    elif safe_out_path is None:
        sys.stdout.write(yaml_text)
    else:
        print(f"[OK] 已生成 Clash Verge Rev 配置: {safe_out_path}")
        if safe_vless_path is not None:
            print(f"[OK] 已导出 vless:// 分享链接: {safe_vless_path}")
        else:
            print("[INFO] 手机端 vless:// 分享链接（兼容 Shadowrocket / v2rayNG）：")
            for link in vless_links:
                print(link)

    return 0


def _ensure_utf8_stdio() -> None:
    """Force UTF-8 on stdout/stderr so Windows GBK/cp1252 locales never garble YAML or Chinese diagnostics."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(OSError, ValueError):
                reconfigure(encoding="utf-8", errors="replace")


if __name__ == "__main__":
    _ensure_utf8_stdio()
    raise SystemExit(main())
