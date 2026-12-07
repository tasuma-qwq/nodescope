"""Isolated ephemeral Mihomo runner for zero-disruption subscription checks.

Spawns a temporary loopback-only (tun.enable=false, allow-lan=false) mihomo
process in a private temporary directory with one local mixed listener per
candidate node. Never modifies the active Clash Verge profile or interrupts
existing TUN/system proxy connections.
"""
from __future__ import annotations

import asyncio
import copy
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Set

import yaml

from core.clash_api import ClashController
from core.parallel import find_free_ports
from core.paths import runtime_root
from utils.config_loader import load_config

PROJECT_ROOT = Path(__file__).resolve().parents[1]

_BUILTIN_OUTBOUNDS = frozenset({"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"})

_VIRTUAL_IFACE_TOKENS = (
    "meta",
    "mihomo",
    "clash",
    "wintun",
    "utun",
    "tun",
    "tap",
    "tailscale",
    "wireguard",
    "zerotier",
    "loopback",
    "vethernet",
    "vmware",
    "virtualbox",
    "hyper-v",
    "docker",
    "wsl",
)


def find_mihomo_binary() -> Optional[Path]:
    """Locate a local mihomo / verge-mihomo executable without touching active state."""
    candidates: List[Path] = []
    env_path = os.environ.get("NODESCOPE_MIHOMO_PATH", "").strip()
    if env_path:
        candidates.append(Path(env_path))

    try:
        cfg = load_config("config.yaml") or {}
        cfg_path = str(cfg.get("mihomo_path") or "").strip()
        if cfg_path:
            candidates.append(Path(cfg_path))
    except Exception:
        pass

    # Runtime directory first (for bundled Release NodeScope-Windows-x64/mihomo.exe),
    # then source/Clash Verge parent directories.
    parent_roots = [runtime_root(), PROJECT_ROOT]
    if len(PROJECT_ROOT.parents) >= 2:
        parent_roots.append(PROJECT_ROOT.parents[1])
    for base in parent_roots:
        for name in ("mihomo.exe", "verge-mihomo.exe", "verge-mihomo-alpha.exe", "mihomo", "verge-mihomo"):
            candidates.append(base / name)

    if sys.platform == "win32":
        for root_env in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):
            root = os.environ.get(root_env, "").strip()
            if not root:
                continue
            for sub in (
                "Clash Verge",
                r"Programs\Clash Verge",
                "Mihomo Party",
                r"Programs\Mihomo Party",
                "Clash Nyanpasu",
                "FlClash",
            ):
                for exe in ("verge-mihomo.exe", "verge-mihomo-alpha.exe", "mihomo.exe", "FlClashCore.exe"):
                    candidates.append(Path(root) / sub / exe)

    for bin_name in ("verge-mihomo", "mihomo", "clash-meta"):
        found = shutil.which(bin_name)
        if found:
            candidates.append(Path(found))

    for path in candidates:
        try:
            if path.is_file():
                return path
        except OSError:
            continue
    return None


def detect_physical_interface() -> Optional[str]:
    """Return active physical NIC name on Windows only when a TUN adapter is up.

    Avoids routing loops where an ephemeral mihomo child would otherwise be
    captured by an active Clash Verge TUN interface. Never raises and never
    imports ctypes at module top level.
    """
    if sys.platform != "win32":
        return None
    try:
        cmd = [
            "powershell",
            "-NoProfile",
            "-Command",
            (
                "$adapters = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' }; "
                "$hasTun = $adapters | Where-Object { $_.Name -match 'Meta|Mihomo|Clash|Wintun|TUN' -or $_.InterfaceDescription -match 'Wintun|TAP|TUN' }; "
                "if (-not $hasTun) { return }; "
                "$phys = $adapters | Where-Object { $_.HardwareInterface -eq $true -and $_.Name -notmatch 'Meta|Mihomo|Clash|vEthernet|VMware|VirtualBox|Tailscale|WireGuard|ZeroTier|Loopback|Bluetooth' } | Select-Object -First 1 -ExpandProperty Name; "
                "if ($phys) { Write-Output $phys }"
            ),
        ]
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=4,
            creationflags=creationflags,
        )
        if res.returncode == 0:
            name = (res.stdout or "").strip().splitlines()
            if name:
                candidate = name[0].strip()
                lower = candidate.lower()
                if candidate and not any(tok in lower for tok in _VIRTUAL_IFACE_TOKENS):
                    return candidate
    except Exception:
        pass
    return None


def _clean_proxy_groups(
    proxy_groups: Optional[List[Dict[str, Any]]],
    proxy_names: Set[str],
) -> List[Dict[str, Any]]:
    if not proxy_groups:
        return []

    raw_valid: List[Dict[str, Any]] = []
    seen_group_names: Set[str] = set()
    for raw in proxy_groups:
        if not isinstance(raw, dict):
            continue
        gname = str(raw.get("name") or "").strip()
        if not gname or gname in proxy_names or gname in _BUILTIN_OUTBOUNDS or gname in seen_group_names:
            continue
        seen_group_names.add(gname)
        raw_valid.append(copy.deepcopy(raw))

    if not raw_valid:
        return []

    allowed_targets = proxy_names | seen_group_names | set(_BUILTIN_OUTBOUNDS)
    cleaned: List[Dict[str, Any]] = []
    for grp in raw_valid:
        grp.pop("use", None)
        members = grp.get("proxies")
        valid_members: List[str] = []
        if isinstance(members, list):
            for item in members:
                mname = str(item or "").strip()
                if mname and mname in allowed_targets and mname != grp.get("name") and mname not in valid_members:
                    valid_members.append(mname)
        if not valid_members:
            valid_members = ["DIRECT"]
        grp["proxies"] = valid_members
        if not grp.get("type"):
            grp["type"] = "select"
        cleaned.append(grp)
    return cleaned


def _to_plain_builtin(value: Any) -> Any:
    """Recursively normalize ruamel.yaml round-trip subclasses into plain Python builtins for PyYAML safe_dump."""
    if value is None or type(value) in (str, int, float, bool):
        return value
    if isinstance(value, bool):
        return bool(value)
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        return float(value)
    if isinstance(value, str):
        return str(value)
    if isinstance(value, dict):
        return {str(k): _to_plain_builtin(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_to_plain_builtin(item) for item in value]
    return str(value)


def build_ephemeral_config(
    all_proxies: List[Dict[str, Any]],
    target_names: List[str],
    listener_ports: List[int],
    ctl_addr: str,
    secret: str,
    interface_name: Optional[str] = None,
    proxy_groups: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Build a loopback-only, no-TUN Mihomo config with per-node mixed listeners."""
    if len(target_names) != len(listener_ports):
        raise ValueError("target_names and listener_ports must have the same length")
    plain_proxies = _to_plain_builtin(all_proxies)
    plain_groups = _to_plain_builtin(proxy_groups) if proxy_groups is not None else None
    proxies = copy.deepcopy(plain_proxies) if isinstance(plain_proxies, list) else []
    target_names = [str(name) for name in target_names]
    proxy_names: Set[str] = set()
    for proxy in proxies:
        if not isinstance(proxy, dict):
            continue
        pname = str(proxy.get("name") or "").strip()
        if pname:
            proxy_names.add(pname)
        if interface_name and not proxy.get("interface-name") and not proxy.get("dialer-proxy"):
            proxy["interface-name"] = interface_name

    cleaned_groups = _clean_proxy_groups(plain_groups, proxy_names)

    listeners = [
        {
            "name": f"ns-{idx}",
            "type": "mixed",
            "listen": "127.0.0.1",
            "port": port,
            "proxy": name,
        }
        for idx, (name, port) in enumerate(zip(target_names, listener_ports))
    ]

    cfg: Dict[str, Any] = {
        "mode": "rule",
        "allow-lan": False,
        "bind-address": "127.0.0.1",
        "mixed-port": 0,
        "log-level": "silent",
        "ipv6": False,
        "external-controller": ctl_addr,
        "secret": secret,
        "profile": {"store-selected": False, "store-fake-ip": False},
        "dns": {
            "enable": True,
            "ipv6": False,
            "enhanced-mode": "redir-host",
            "default-nameserver": ["223.5.5.5", "119.29.29.29"],
            "nameserver": ["https://223.5.5.5/dns-query", "https://dns.alidns.com/dns-query"],
            "proxy-server-nameserver": ["https://223.5.5.5/dns-query"],
        },
        "tun": {"enable": False},
        "proxies": proxies,
        "listeners": listeners,
        "rules": ["MATCH,REJECT"],
    }
    if cleaned_groups:
        cfg["proxy-groups"] = cleaned_groups
    if interface_name:
        cfg["interface-name"] = interface_name
    return cfg


def _scrub_config_file(temp_dir: Optional[Path]) -> None:
    if temp_dir is None:
        return
    cfg_file = temp_dir / "config.yaml"
    try:
        if cfg_file.exists():
            cfg_file.write_bytes(b"")
            cfg_file.unlink(missing_ok=True)
    except BaseException:
        pass


class EphemeralMihomoRunner:
    """Async context manager that runs an isolated Mihomo child for a batch."""

    def __init__(
        self,
        all_proxies: List[Dict[str, Any]],
        target_names: List[str],
        *,
        proxy_groups: Optional[List[Dict[str, Any]]] = None,
        binary: Optional[Path] = None,
        interface_name: Optional[str] = None,
        startup_timeout: float = 8.0,
    ):
        self.all_proxies = list(all_proxies or [])
        self.target_names = list(target_names or [])
        self.proxy_groups = list(proxy_groups) if proxy_groups is not None else None
        self.binary = binary or find_mihomo_binary()
        self.interface_name = interface_name
        self.startup_timeout = startup_timeout
        self._tempdir: Optional[Path] = None
        self._process: Optional[subprocess.Popen] = None
        self.controller: Optional[ClashController] = None
        self.port_by_name: Dict[str, int] = {}

    async def __aenter__(self) -> "EphemeralMihomoRunner":
        if self.binary is None or not Path(self.binary).is_file():
            raise RuntimeError("未找到本地 mihomo / verge-mihomo 内核程序")
        if not self.target_names:
            raise ValueError("没有可检测的目标节点")

        # Detect physical NIC BEFORE allocating ephemeral ports so the slow
        # PowerShell adapter query does not widen the port race window.
        iface = self.interface_name
        if iface is None:
            iface = await asyncio.to_thread(detect_physical_interface)

        ports = find_free_ports(len(self.target_names) + 1)
        if len(ports) < len(self.target_names) + 1:
            raise RuntimeError("本机空闲端口不足，无法启动隔离检测内核")

        ctl_port = ports[-1]
        listener_ports = ports[:-1]
        ctl_addr = f"127.0.0.1:{ctl_port}"
        secret = secrets.token_hex(24)

        cfg = build_ephemeral_config(
            self.all_proxies,
            self.target_names,
            listener_ports,
            ctl_addr,
            secret,
            interface_name=iface,
            proxy_groups=self.proxy_groups,
        )

        try:
            self._tempdir = Path(tempfile.mkdtemp(prefix="nodescope-mihomo-"))
            cfg_path = self._tempdir / "config.yaml"
            cfg_path.write_text(
                yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False),
                encoding="utf-8",
            )

            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
            self._process = subprocess.Popen(
                [str(self.binary), "-d", str(self._tempdir), "-f", str(cfg_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=creationflags,
            )
            self.controller = ClashController(f"http://{ctl_addr}", secret)
            self.port_by_name = dict(zip(self.target_names, listener_ports))

            loop = asyncio.get_running_loop()
            deadline = loop.time() + self.startup_timeout
            ready = False
            while loop.time() < deadline:
                if self._process.poll() is not None:
                    raise RuntimeError("隔离检测内核提前退出，请检查订阅节点协议兼容性")
                proxies_state = await self.controller.get_proxies()
                if isinstance(proxies_state, dict) and proxies_state:
                    ready = True
                    break
                await asyncio.sleep(0.2)

            if not ready:
                raise RuntimeError("隔离检测内核启动超时")
            return self
        except BaseException:
            await self._cleanup()
            raise

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self._cleanup()

    async def _cleanup(self) -> None:
        proc = self._process
        self._process = None
        temp = self._tempdir
        self._tempdir = None

        # Immediately scrub plaintext config.yaml synchronously before any await.
        _scrub_config_file(temp)

        try:
            if proc is not None:
                try:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            await asyncio.to_thread(proc.wait, 2)
                        except BaseException:
                            try:
                                proc.kill()
                            except BaseException:
                                pass
                            try:
                                proc.wait(timeout=2)
                            except BaseException:
                                pass
                except BaseException:
                    try:
                        proc.kill()
                        proc.wait(timeout=2)
                    except BaseException:
                        pass
        finally:
            if proc is not None:
                try:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=1)
                except BaseException:
                    pass
            if temp is not None:
                _scrub_config_file(temp)
                for attempt in range(5):
                    try:
                        if not temp.exists():
                            break
                        shutil.rmtree(temp)
                        break
                    except OSError:
                        if attempt == 4:
                            shutil.rmtree(temp, ignore_errors=True)
                        else:
                            time.sleep(0.05)
