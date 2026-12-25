"""Tests for scripts/build_clash_profile.py (pure Python 3.12 stdlib CLI)."""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "scripts" / "build_clash_profile.py"
TEMPLATE_SINGLE = REPO_ROOT / "templates" / "clash-single.example.yaml"
TEMPLATE_DUAL = REPO_ROOT / "templates" / "clash-dual-fallback.example.yaml"

PLACEHOLDER_UUID_1 = "00000000-0000-4000-8000-000000000001"
PLACEHOLDER_UUID_2 = "00000000-0000-4000-8000-000000000002"
PLACEHOLDER_PBK_1 = "REPLACE_WITH_43_CHAR_REALITY_PUBLIC_KEY_001"
PLACEHOLDER_PBK_2 = "REPLACE_WITH_43_CHAR_REALITY_PUBLIC_KEY_002"


def _load_module():
    spec = importlib.util.spec_from_file_location("build_clash_profile", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


bcp = _load_module()


def run_cli(*args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    run_env = os.environ.copy()
    run_env.setdefault("PYTHONUTF8", "1")
    run_env.setdefault("PYTHONIOENCODING", "utf-8")
    if env:
        run_env.update(env)
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        cwd=REPO_ROOT,
        env=run_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )


def make_node_arg(
    *,
    name: str = "GCP-Primary-Reality",
    server: str = "203.0.113.10",
    port: str = "443",
    uuid: str = PLACEHOLDER_UUID_1,
    public_key: str = PLACEHOLDER_PBK_1,
    short_id: str = "01234567",
    sni: str = "www.microsoft.com",
) -> str:
    return (
        f"name={name},server={server},port={port},uuid={uuid},"
        f"public-key={public_key},short-id={short_id},sni={sni}"
    )


class TestStdlibOnly:
    """Verify scripts/build_clash_profile.py imports strictly Python stdlib modules."""

    def test_only_stdlib_imports(self) -> None:
        tree = ast.parse(SCRIPT_PATH.read_text(encoding="utf-8"), filename=str(SCRIPT_PATH))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        non_stdlib = imported - set(sys.stdlib_module_names)
        assert not non_stdlib, f"Non-stdlib imports detected: {sorted(non_stdlib)}"


class TestTemplateValidation:
    """Both repository example templates must pass --validate-only."""

    @pytest.mark.parametrize(
        "template_path",
        [TEMPLATE_SINGLE, TEMPLATE_DUAL],
        ids=["single-example", "dual-fallback-example"],
    )
    def test_example_templates_pass_validate_only(self, template_path: Path) -> None:
        result = run_cli("--validate-only", str(template_path))
        assert result.returncode == 0, f"stderr: {result.stderr}\nstdout: {result.stdout}"
        assert "校验通过" in result.stdout

    def test_cli_outputs_utf8_even_under_gbk_env(self) -> None:
        result = run_cli(
            "--validate-only",
            str(TEMPLATE_SINGLE),
            env={"PYTHONIOENCODING": "gbk", "PYTHONUTF8": "0"},
        )
        assert result.returncode == 0, f"stderr: {result.stderr}\nstdout: {result.stdout}"
        assert result.stdout is not None and "校验通过" in result.stdout


class TestProfileGeneration:
    """Single-node and dual-node YAML generation + vless:// export."""

    def test_single_node_generation_and_self_validation(self, tmp_path: Path) -> None:
        out_yaml = tmp_path / "single.yaml"
        vless_file = tmp_path / "single_vless.txt"

        result = run_cli(
            "--node",
            make_node_arg(name="GCP-US", short_id="01234567"),
            "--out",
            str(out_yaml),
            "--vless-out",
            str(vless_file),
        )
        assert result.returncode == 0, f"stderr: {result.stderr}"
        assert out_yaml.exists()
        assert vless_file.exists()

        yaml_text = out_yaml.read_text(encoding="utf-8")
        assert 'name: "GCP-US"' in yaml_text
        assert "type: vless" in yaml_text
        assert "server: 203.0.113.10" in yaml_text
        assert "port: 443" in yaml_text
        assert f"uuid: {PLACEHOLDER_UUID_1}" in yaml_text
        assert "flow: xtls-rprx-vision" in yaml_text
        assert "servername: www.microsoft.com" in yaml_text
        assert "client-fingerprint: chrome" in yaml_text
        assert f"public-key: {PLACEHOLDER_PBK_1}" in yaml_text
        # short-id MUST be double-quoted in serialized YAML
        assert 'short-id: "01234567"' in yaml_text

        # Required proxy-groups and dns/rules sections
        assert "dns:" in yaml_text
        assert "proxy-groups:" in yaml_text
        assert 'name: "PROXY"' in yaml_text
        assert "type: select" in yaml_text
        assert 'name: "Fallback"' in yaml_text
        assert "type: fallback" in yaml_text
        assert 'name: "Auto"' in yaml_text
        assert "type: url-test" in yaml_text
        assert "rules:" in yaml_text
        assert "MATCH,PROXY" in yaml_text

        # Generated YAML must pass --validate-only
        val = run_cli("--validate-only", str(out_yaml))
        assert val.returncode == 0, f"stderr: {val.stderr}"

        # Verify vless:// link format
        links = [line.strip() for line in vless_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(links) == 1
        parsed = urlparse(links[0])
        assert parsed.scheme == "vless"
        assert parsed.username == PLACEHOLDER_UUID_1
        assert parsed.hostname == "203.0.113.10"
        assert parsed.port == 443
        assert unquote(parsed.fragment) == "GCP-US"
        qs = parse_qs(parsed.query, keep_blank_values=True)
        assert qs == {
            "encryption": ["none"],
            "flow": ["xtls-rprx-vision"],
            "security": ["reality"],
            "sni": ["www.microsoft.com"],
            "fp": ["chrome"],
            "pbk": [PLACEHOLDER_PBK_1],
            "sid": ["01234567"],
            "type": ["tcp"],
        }

    def test_dual_node_generation_via_repeated_node_flags(self, tmp_path: Path) -> None:
        out_yaml = tmp_path / "dual.yaml"
        result = run_cli(
            "--node",
            make_node_arg(
                name="GCP-Primary",
                server="203.0.113.10",
                port="443",
                uuid=PLACEHOLDER_UUID_1,
                public_key=PLACEHOLDER_PBK_1,
                short_id="01234567",
                sni="www.microsoft.com",
            ),
            "--node",
            make_node_arg(
                name="GCP-Backup",
                server="198.51.100.20",
                port="8443",
                uuid=PLACEHOLDER_UUID_2,
                public_key=PLACEHOLDER_PBK_2,
                short_id="89abcdef",
                sni="www.apple.com",
            ),
            "--out",
            str(out_yaml),
            "--print-vless",
        )
        assert result.returncode == 0, f"stderr: {result.stderr}"

        yaml_text = out_yaml.read_text(encoding="utf-8")
        assert 'name: "GCP-Primary"' in yaml_text
        assert 'name: "GCP-Backup"' in yaml_text
        assert 'short-id: "01234567"' in yaml_text
        assert 'short-id: "89abcdef"' in yaml_text
        assert "port: 8443" in yaml_text

        val = run_cli("--validate-only", str(out_yaml))
        assert val.returncode == 0, f"stderr: {val.stderr}"

        vless_lines = [line.strip() for line in result.stdout.splitlines() if line.startswith("vless://")]
        assert len(vless_lines) == 2
        assert "203.0.113.10:443" in vless_lines[0]
        assert "198.51.100.20:8443" in vless_lines[1]

    def test_dual_node_generation_via_config_json_and_ipv6(self, tmp_path: Path) -> None:
        cfg_file = tmp_path / "nodes.json"
        out_yaml = tmp_path / "from_json.yaml"
        vless_file = tmp_path / "from_json.vless.txt"

        cfg_file.write_text(
            json.dumps(
                {
                    "nodes": [
                        {
                            "name": "GCP-IPv4",
                            "server": "203.0.113.10",
                            "port": 443,
                            "uuid": PLACEHOLDER_UUID_1,
                            "public-key": PLACEHOLDER_PBK_1,
                            "short-id": "",
                            "servername": "www.microsoft.com",
                        },
                        {
                            "name": "GCP IPv6 Node",
                            "server": "2001:db8::10",
                            "port": 8443,
                            "uuid": PLACEHOLDER_UUID_2,
                            "public-key": PLACEHOLDER_PBK_2,
                            "short-id": "0011aabbccddeeff",
                            "servername": "www.apple.com",
                        },
                    ]
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )

        result = run_cli(
            "--config-json",
            str(cfg_file),
            "--out",
            str(out_yaml),
            "--vless-out",
            str(vless_file),
        )
        assert result.returncode == 0, f"stderr: {result.stderr}"

        yaml_text = out_yaml.read_text(encoding="utf-8")
        assert 'short-id: ""' in yaml_text
        assert 'short-id: "0011aabbccddeeff"' in yaml_text
        assert 'server: "2001:db8::10"' in yaml_text

        val = run_cli("--validate-only", str(out_yaml))
        assert val.returncode == 0, f"stderr: {val.stderr}"

        links = [line.strip() for line in vless_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(links) == 2
        assert f"@{ '[2001:db8::10]' }:8443?" in links[1]
        assert links[1].endswith("#GCP%20IPv6%20Node")

    def test_stdout_yaml_when_no_out_flag(self) -> None:
        result = run_cli("--node", make_node_arg())
        assert result.returncode == 0, f"stderr: {result.stderr}"
        assert "proxies:" in result.stdout
        assert 'short-id: "01234567"' in result.stdout


class TestInvalidInputsCLI:
    """Invalid node inputs must be rejected with clear Chinese diagnostics."""

    @pytest.mark.parametrize(
        "bad_short_id",
        ["1", "012", "0123456", "0123456789abcdef00", "0123456g"],
        ids=["len-1", "len-3", "len-7-odd", "len-18-too-long", "non-hex"],
    )
    def test_reject_invalid_short_id(self, bad_short_id: str) -> None:
        result = run_cli("--node", make_node_arg(short_id=bad_short_id))
        assert result.returncode != 0
        assert "short-id" in result.stderr

    @pytest.mark.parametrize(
        "bad_sni",
        [
            "https://www.microsoft.com",
            "http://www.microsoft.com",
            "www.microsoft.com/en-us",
            "www.micro soft.com",
            "www.microsoft.com:443",
            "203.0.113.10",
            "localhost",
        ],
    )
    def test_reject_invalid_servername(self, bad_sni: str) -> None:
        result = run_cli("--node", make_node_arg(sni=bad_sni))
        assert result.returncode != 0
        assert "servername" in result.stderr or "SNI" in result.stderr

    @pytest.mark.parametrize(
        "bad_uuid",
        [
            "not-a-uuid",
            "00000000-0000-4000-8000-00000000000",
            "00000000-0000-4000-8000-00000000000g",
            "00000000000040008000000000000001",
        ],
    )
    def test_reject_invalid_uuid(self, bad_uuid: str) -> None:
        result = run_cli("--node", make_node_arg(uuid=bad_uuid))
        assert result.returncode != 0
        assert "UUID" in result.stderr or "uuid" in result.stderr

    @pytest.mark.parametrize(
        "bad_pbk",
        [
            "REPLACE_WITH_43_CHAR_REALITY_PUBLIC_KEY_00",  # 42 chars
            "REPLACE_WITH_43_CHAR_REALITY_PUBLIC_KEY_0012",  # 44 chars
            "REPLACE+WITH/43=CHAR_REALITY_PUBLIC_KEY_001",  # invalid base64url chars
        ],
    )
    def test_reject_invalid_public_key(self, bad_pbk: str) -> None:
        result = run_cli("--node", make_node_arg(public_key=bad_pbk))
        assert result.returncode != 0
        assert "public-key" in result.stderr

    @pytest.mark.parametrize("bad_port", ["0", "-1", "65536", "abc", "443.5"])
    def test_reject_invalid_port(self, bad_port: str) -> None:
        result = run_cli("--node", make_node_arg(port=bad_port))
        assert result.returncode != 0
        assert "port" in result.stderr or "端口" in result.stderr

    @pytest.mark.parametrize(
        "bad_server",
        ["https://203.0.113.10", "203.0.113.10/path", "999.999.999.999", "bad host"],
    )
    def test_reject_invalid_server(self, bad_server: str) -> None:
        result = run_cli("--node", make_node_arg(server=bad_server))
        assert result.returncode != 0
        assert "server" in result.stderr

    def test_reject_non_string_short_id_in_json(self, tmp_path: Path) -> None:
        cfg = tmp_path / "bad_json.json"
        cfg.write_text(
            json.dumps(
                [
                    {
                        "name": "Node1",
                        "server": "203.0.113.10",
                        "port": 443,
                        "uuid": PLACEHOLDER_UUID_1,
                        "public-key": PLACEHOLDER_PBK_1,
                        "short-id": 12345678,
                        "servername": "www.microsoft.com",
                    }
                ]
            ),
            encoding="utf-8",
        )
        result = run_cli("--config-json", str(cfg))
        assert result.returncode != 0
        assert "short-id" in result.stderr

    def test_reject_more_than_two_nodes(self) -> None:
        result = run_cli(
            "--node",
            make_node_arg(name="Node-1"),
            "--node",
            make_node_arg(name="Node-2"),
            "--node",
            make_node_arg(name="Node-3"),
        )
        assert result.returncode != 0
        assert "2" in result.stderr

    def test_reject_duplicate_node_names(self) -> None:
        result = run_cli(
            "--node",
            make_node_arg(name="Same-Name", server="203.0.113.10"),
            "--node",
            make_node_arg(name="Same-Name", server="198.51.100.20"),
        )
        assert result.returncode != 0
        assert "重复" in result.stderr


class TestValidateOnlyTraps:
    """--validate-only must catch YAML traps, invalid fields, and broken group references."""

    @staticmethod
    def _valid_base_yaml() -> str:
        result = run_cli(
            "--node",
            make_node_arg(
                name="GCP-Primary-Reality",
                server="203.0.113.10",
                port="443",
                uuid=PLACEHOLDER_UUID_1,
                public_key=PLACEHOLDER_PBK_1,
                short_id="01234567",
                sni="www.microsoft.com",
            ),
        )
        assert result.returncode == 0, f"failed to build base yaml: {result.stderr}"
        return result.stdout

    def _write_yaml(self, tmp_path: Path, name: str, text: str) -> Path:
        p = tmp_path / name
        p.write_text(text, encoding="utf-8")
        return p

    def test_reject_unquoted_numeric_short_id(self, tmp_path: Path) -> None:
        base = self._valid_base_yaml()
        broken = base.replace('short-id: "01234567"', "short-id: 01234567")
        yaml_path = self._write_yaml(tmp_path, "unquoted_num.yaml", broken)

        result = run_cli("--validate-only", str(yaml_path))
        assert result.returncode != 0
        assert "short-id" in result.stderr
        assert "双引号" in result.stderr

    @pytest.mark.parametrize("sci_val", ["1234e5", "1e6", "12e34", "0e1234"])
    def test_reject_unquoted_scientific_notation_short_id(self, tmp_path: Path, sci_val: str) -> None:
        base = self._valid_base_yaml()
        broken = base.replace('short-id: "01234567"', f"short-id: {sci_val}")
        yaml_path = self._write_yaml(tmp_path, f"sci_{sci_val}.yaml", broken)

        result = run_cli("--validate-only", str(yaml_path))
        assert result.returncode != 0
        assert "short-id" in result.stderr
        assert "科学计数法" in result.stderr or "双引号" in result.stderr

    def test_reject_single_quoted_short_id(self, tmp_path: Path) -> None:
        base = self._valid_base_yaml()
        broken = base.replace('short-id: "01234567"', "short-id: '01234567'")
        yaml_path = self._write_yaml(tmp_path, "single_quote.yaml", broken)

        result = run_cli("--validate-only", str(yaml_path))
        assert result.returncode != 0
        assert "双引号" in result.stderr

    def test_reject_odd_length_short_id_in_yaml(self, tmp_path: Path) -> None:
        base = self._valid_base_yaml()
        broken = base.replace('short-id: "01234567"', 'short-id: "0123456"')
        yaml_path = self._write_yaml(tmp_path, "odd_sid.yaml", broken)

        result = run_cli("--validate-only", str(yaml_path))
        assert result.returncode != 0
        assert "奇数" in result.stderr or "偶数" in result.stderr

    def test_reject_https_servername_in_yaml(self, tmp_path: Path) -> None:
        base = self._valid_base_yaml()
        broken = base.replace("servername: www.microsoft.com", "servername: https://www.microsoft.com")
        yaml_path = self._write_yaml(tmp_path, "https_sni.yaml", broken)

        result = run_cli("--validate-only", str(yaml_path))
        assert result.returncode != 0
        assert "https://" in result.stderr or "协议头" in result.stderr

    def test_reject_invalid_uuid_and_pbk_and_port_in_yaml(self, tmp_path: Path) -> None:
        base = self._valid_base_yaml()
        broken = (
            base.replace(PLACEHOLDER_UUID_1, "bad-uuid-format")
            .replace(PLACEHOLDER_PBK_1, "TOO_SHORT_KEY")
            .replace("port: 443", "port: 70000")
        )
        yaml_path = self._write_yaml(tmp_path, "multi_err.yaml", broken)

        result = run_cli("--validate-only", str(yaml_path))
        assert result.returncode != 0
        assert "uuid" in result.stderr.lower()
        assert "public-key" in result.stderr
        assert "port" in result.stderr or "端口" in result.stderr

    def test_reject_broken_proxy_group_reference(self, tmp_path: Path) -> None:
        base = self._valid_base_yaml()
        broken = base.replace('      - "GCP-Primary-Reality"', '      - "NonExistent-Node"', 1)
        yaml_path = self._write_yaml(tmp_path, "broken_ref.yaml", broken)

        result = run_cli("--validate-only", str(yaml_path))
        assert result.returncode != 0
        assert "NonExistent-Node" in result.stderr

    def test_reject_proxy_group_self_reference(self, tmp_path: Path) -> None:
        base = self._valid_base_yaml()
        broken = base.replace('      - "Fallback"', '      - "PROXY"', 1)
        yaml_path = self._write_yaml(tmp_path, "self_ref.yaml", broken)

        result = run_cli("--validate-only", str(yaml_path))
        assert result.returncode != 0
        assert "PROXY" in result.stderr

    def test_reject_proxy_group_cycle(self, tmp_path: Path) -> None:
        base = self._valid_base_yaml()
        # Make Fallback reference PROXY while PROXY already references Fallback
        broken = base.replace(
            '  - name: "Fallback"\n    type: fallback\n    url: "https://www.gstatic.com/generate_204"\n    interval: 120\n    timeout: 5000\n    proxies:\n      - "GCP-Primary-Reality"',
            '  - name: "Fallback"\n    type: fallback\n    url: "https://www.gstatic.com/generate_204"\n    interval: 120\n    timeout: 5000\n    proxies:\n      - "PROXY"',
        )
        yaml_path = self._write_yaml(tmp_path, "cycle.yaml", broken)

        result = run_cli("--validate-only", str(yaml_path))
        assert result.returncode != 0
        assert "循环引用" in result.stderr

    def test_reject_rule_referencing_unknown_group(self, tmp_path: Path) -> None:
        base = self._valid_base_yaml()
        broken = base.replace("  - MATCH,PROXY", "  - MATCH,MISSING_GROUP")
        yaml_path = self._write_yaml(tmp_path, "bad_rule.yaml", broken)

        result = run_cli("--validate-only", str(yaml_path))
        assert result.returncode != 0
        assert "MISSING_GROUP" in result.stderr

    def test_reject_tab_indentation(self, tmp_path: Path) -> None:
        base = self._valid_base_yaml()
        broken = base.replace("    type: vless", "\ttype: vless")
        yaml_path = self._write_yaml(tmp_path, "tab_indent.yaml", broken)

        result = run_cli("--validate-only", str(yaml_path))
        assert result.returncode != 0
        assert "Tab" in result.stderr


class TestSafeOutputPathGuardrail:
    """Refuse writing directly into Clash Verge Rev runtime directories."""

    @pytest.mark.parametrize(
        "rel_parts",
        [
            ("io.github.clash-verge-rev.clash-verge-rev", "profiles", "generated.yaml"),
            ("AppData", "Roaming", "clash-verge", "profiles", "generated.yaml"),
            (".config", "clash-verge-rev", "profiles", "generated.yaml"),
            (".config", "mihomo", "config.yaml"),
        ],
    )
    def test_block_unsafe_clash_runtime_output_paths(
        self, tmp_path: Path, rel_parts: tuple[str, ...]
    ) -> None:
        unsafe_target = tmp_path.joinpath(*rel_parts)
        result = run_cli("--node", make_node_arg(), "--out", str(unsafe_target))
        assert result.returncode != 0
        assert "安全护栏" in result.stderr or "禁止" in result.stderr
        assert not unsafe_target.exists()

    def test_block_unsafe_vless_out_path(self, tmp_path: Path) -> None:
        safe_yaml = tmp_path / "safe.yaml"
        unsafe_vless = tmp_path / "io.github.clash-verge-rev.clash-verge-rev" / "vless.txt"
        result = run_cli(
            "--node",
            make_node_arg(),
            "--out",
            str(safe_yaml),
            "--vless-out",
            str(unsafe_vless),
        )
        assert result.returncode != 0
        assert not unsafe_vless.exists()
        assert not safe_yaml.exists()


class TestDirectFlagsAndUriExport:
    """Test primary/backup CLI flags and --export-uri / --uri-out mobile URI flags."""

    def test_single_node_direct_flags_and_uri_out(self, tmp_path: Path) -> None:
        out_yaml = tmp_path / "direct_single.yaml"
        uri_file = tmp_path / "direct_single.uri.txt"

        result = run_cli(
            "--name",
            "GCP 香港主节点",
            "--server",
            "203.0.113.10",
            "--port",
            "443",
            "--uuid",
            PLACEHOLDER_UUID_1,
            "--public-key",
            PLACEHOLDER_PBK_1,
            "--short-id",
            "12e45678",
            "--servername",
            "www.microsoft.com",
            "--out",
            str(out_yaml),
            "--uri-out",
            str(uri_file),
        )
        assert result.returncode == 0, f"stderr: {result.stderr}"
        yaml_text = out_yaml.read_text(encoding="utf-8")
        assert 'name: "GCP 香港主节点"' in yaml_text
        assert 'short-id: "12e45678"' in yaml_text

        val = run_cli("--validate-only", str(out_yaml))
        assert val.returncode == 0, f"stderr: {val.stderr}"

        links = [line.strip() for line in uri_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(links) == 1
        parsed = urlparse(links[0])
        assert parsed.scheme == "vless"
        assert parsed.fragment == "GCP%20%E9%A6%99%E6%B8%AF%E4%B8%BB%E8%8A%82%E7%82%B9"
        assert unquote(parsed.fragment) == "GCP 香港主节点"
        qs = parse_qs(parsed.query, keep_blank_values=True)
        assert qs["sid"] == ["12e45678"]
        assert qs["encryption"] == ["none"]
        assert qs["flow"] == ["xtls-rprx-vision"]
        assert qs["security"] == ["reality"]
        assert qs["fp"] == ["chrome"]
        assert qs["type"] == ["tcp"]

    def test_dual_node_direct_flags_and_export_uri(self, tmp_path: Path) -> None:
        out_yaml = tmp_path / "direct_dual.yaml"
        result = run_cli(
            "--name",
            "GCP-Primary",
            "--server",
            "203.0.113.10",
            "--port",
            "443",
            "--uuid",
            PLACEHOLDER_UUID_1,
            "--pbk",
            PLACEHOLDER_PBK_1,
            "--sid",
            "01234567",
            "--sni",
            "www.microsoft.com",
            "--backup-name",
            "GCP-Backup (8443)",
            "--backup-server",
            "198.51.100.20",
            "--backup-port",
            "8443",
            "--backup-uuid",
            PLACEHOLDER_UUID_2,
            "--backup-pbk",
            PLACEHOLDER_PBK_2,
            "--backup-sid",
            "fedcba98",
            "--backup-sni",
            "www.apple.com",
            "--out",
            str(out_yaml),
            "--export-uri",
        )
        assert result.returncode == 0, f"stderr: {result.stderr}"
        yaml_text = out_yaml.read_text(encoding="utf-8")
        assert 'name: "PROXY"' in yaml_text
        assert 'name: "Fallback"' in yaml_text
        assert 'name: "Auto"' in yaml_text
        assert 'name: "GCP-Primary"' in yaml_text
        assert 'name: "GCP-Backup (8443)"' in yaml_text
        assert 'short-id: "01234567"' in yaml_text
        assert 'short-id: "fedcba98"' in yaml_text

        val = run_cli("--validate-only", str(out_yaml))
        assert val.returncode == 0, f"stderr: {val.stderr}"

        vless_lines = [line.strip() for line in result.stdout.splitlines() if line.startswith("vless://")]
        assert len(vless_lines) == 2
        assert vless_lines[0].endswith("#GCP-Primary")
        assert vless_lines[1].endswith("#GCP-Backup%20%288443%29")

    def test_reject_mixing_direct_flags_with_node_or_validate_only(self) -> None:
        r1 = run_cli("--node", make_node_arg(), "--server", "203.0.113.10")
        assert r1.returncode != 0
        assert "[ERROR]" in r1.stderr

        r2 = run_cli("--validate-only", str(TEMPLATE_SINGLE), "--server", "203.0.113.10")
        assert r2.returncode != 0
        assert "[ERROR]" in r2.stderr


class TestAdditionalValidateOnlyBoundaries:
    """Additional raw-YAML boundary traps for --validate-only."""

    @staticmethod
    def _base_yaml() -> str:
        node = bcp.NodeConfig(
            name="GCP-Primary-Reality",
            server="203.0.113.10",
            port=443,
            uuid=PLACEHOLDER_UUID_1,
            public_key=PLACEHOLDER_PBK_1,
            short_id="01234567",
            servername="www.microsoft.com",
        )
        return bcp.render_clash_yaml([node])

    @pytest.mark.parametrize(
        "replacement,expected_hint",
        [
            ("short-id: 12345678", "双引号"),
            ("short-id: 12e45678", "科学计数法"),
            ("short-id: abcd1234", "双引号"),
            ("short-id:", "short-id"),
            ('short-id: "0123456g"', "十六进制"),
            ('short-id: "0123456789abcdef00"', "16"),
        ],
        ids=[
            "unquoted-numeric",
            "unquoted-12e45678",
            "unquoted-hex",
            "empty-unquoted-short-id",
            "non-hex-short-id",
            "over-16-char-short-id",
        ],
    )
    def test_short_id_yaml_boundaries(
        self, tmp_path: Path, replacement: str, expected_hint: str
    ) -> None:
        broken = self._base_yaml().replace('short-id: "01234567"', replacement)
        p = tmp_path / "bad_sid.yaml"
        p.write_text(broken, encoding="utf-8")
        res = run_cli("--validate-only", str(p))
        assert res.returncode != 0
        assert expected_hint in res.stderr

    @pytest.mark.parametrize(
        "bad_sni",
        [
            "http://www.microsoft.com",
            "https://www.microsoft.com",
            "www.microsoft.com/en-us",
            '"www.micro soft.com"',
            "bad_domain..example.com",
        ],
    )
    def test_servername_yaml_boundaries(self, tmp_path: Path, bad_sni: str) -> None:
        broken = self._base_yaml().replace(
            "servername: www.microsoft.com", f"servername: {bad_sni}"
        )
        p = tmp_path / "bad_sni.yaml"
        p.write_text(broken, encoding="utf-8")
        res = run_cli("--validate-only", str(p))
        assert res.returncode != 0
        assert "servername" in res.stderr or "SNI" in res.stderr

    @pytest.mark.parametrize(
        "bad_server",
        ['""', "https://203.0.113.10", "999.999.999.999", "203.0.113.10:443"],
    )
    def test_server_yaml_boundaries(self, tmp_path: Path, bad_server: str) -> None:
        broken = self._base_yaml().replace("server: 203.0.113.10", f"server: {bad_server}")
        p = tmp_path / "bad_server.yaml"
        p.write_text(broken, encoding="utf-8")
        res = run_cli("--validate-only", str(p))
        assert res.returncode != 0
        assert "server" in res.stderr

    def test_reject_duplicate_short_id_key_in_yaml(self, tmp_path: Path) -> None:
        broken = self._base_yaml().replace(
            '      short-id: "01234567"',
            '      short-id: 12345678\n      short-id: "01234567"',
        )
        p = tmp_path / "dup_sid.yaml"
        p.write_text(broken, encoding="utf-8")
        res = run_cli("--validate-only", str(p))
        assert res.returncode != 0
        assert "重复" in res.stderr


class TestUnitValidatorsAndRenderers:
    """Fast unit tests directly exercising core validators and renderers."""

    def test_unit_validate_short_id(self) -> None:
        assert bcp.validate_short_id("") == []
        assert bcp.validate_short_id("0123456789abcdef") == []
        assert bcp.validate_short_id("12e45678", quote_style="double", raw_value='"12e45678"') == []
        assert bcp.validate_short_id("12e45678", quote_style="unquoted", raw_value="12e45678")
        assert bcp.validate_short_id("12345678", quote_style="unquoted", raw_value="12345678")
        assert bcp.validate_short_id("abc")
        assert bcp.validate_short_id("0123456789abcdef00")
        assert bcp.validate_short_id("zzzz")

    def test_unit_validate_servername_uuid_pbk_port_server(self) -> None:
        assert bcp.validate_servername("www.microsoft.com") == []
        assert bcp.validate_servername("https://www.microsoft.com")
        assert bcp.validate_servername("www.microsoft.com/path")
        assert bcp.validate_servername("www.micro soft.com")

        assert bcp.validate_uuid(PLACEHOLDER_UUID_1) == []
        assert bcp.validate_uuid("invalid-uuid")

        assert bcp.validate_public_key(PLACEHOLDER_PBK_1) == []
        assert bcp.validate_public_key("short")
        assert bcp.validate_public_key("A" * 42 + "=")

        port_val, port_errs = bcp.validate_port(443)
        assert port_val == 443 and port_errs == []
        assert bcp.validate_port(0)[1]
        assert bcp.validate_port(65536)[1]
        assert bcp.validate_port(True)[1]

        assert bcp.validate_server("192.0.2.10") == []
        assert bcp.validate_server("2001:db8::1") == []
        assert bcp.validate_server("node.example.com") == []
        assert bcp.validate_server("")
        assert bcp.validate_server("http://192.0.2.10")

    def test_unit_render_dual_yaml_and_validate(self) -> None:
        nodes = [
            bcp.NodeConfig(
                name="Primary",
                server="192.0.2.10",
                port=443,
                uuid=PLACEHOLDER_UUID_1,
                public_key=PLACEHOLDER_PBK_1,
                short_id="12e45678",
                servername="www.microsoft.com",
            ),
            bcp.NodeConfig(
                name="Backup",
                server="198.51.100.20",
                port=8443,
                uuid=PLACEHOLDER_UUID_2,
                public_key=PLACEHOLDER_PBK_2,
                short_id="01234567",
                servername="www.apple.com",
            ),
        ]
        yaml_text = bcp.render_clash_yaml(nodes)
        assert 'short-id: "12e45678"' in yaml_text
        assert 'short-id: "01234567"' in yaml_text
        errs, stats = bcp.validate_clash_yaml_text(yaml_text)
        assert errs == []
        assert stats == {"proxies": 2, "proxy_groups": 3}

    def test_unit_render_vless_uri_encoding(self) -> None:
        node = bcp.NodeConfig(
            name="GCP 节点 #1/测试",
            server="203.0.113.10",
            port=8443,
            uuid=PLACEHOLDER_UUID_1,
            public_key=PLACEHOLDER_PBK_1,
            short_id="01234567",
            servername="www.microsoft.com",
        )
        uri = bcp.render_vless_uri(node)
        parsed = urlparse(uri)
        assert parsed.scheme == "vless"
        assert parsed.username == PLACEHOLDER_UUID_1
        assert parsed.hostname == "203.0.113.10"
        assert parsed.port == 8443
        assert unquote(parsed.fragment) == "GCP 节点 #1/测试"
        assert "%23" in parsed.fragment and "%2F" in parsed.fragment
        qs = parse_qs(parsed.query, keep_blank_values=True)
        assert qs == {
            "encryption": ["none"],
            "flow": ["xtls-rprx-vision"],
            "security": ["reality"],
            "sni": ["www.microsoft.com"],
            "fp": ["chrome"],
            "pbk": [PLACEHOLDER_PBK_1],
            "sid": ["01234567"],
            "type": ["tcp"],
        }
