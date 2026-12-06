"""Standalone portable entrypoint for PyInstaller GitHub Release builds.

Allows non-technical Windows users to download NodeScope-Windows-x64.zip from
GitHub Releases, double-click NodeScope.exe with zero Python installed, and
inspect subscription links or candidate IPs immediately.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
from urllib.request import ProxyHandler, build_opener
import webbrowser

from core.console import configure_unicode_output
from core.paths import executable_dir

configure_unicode_output()


def _wire_bundled_mihomo_env() -> None:
    """Point NODESCOPE_MIHOMO_PATH at bundled mihomo next to NodeScope.exe if present.

    Ensures bundled mihomo.exe is still found even when NodeScope is extracted
    into a read-only directory (e.g. Program Files) and runtime_root() falls
    back to %LOCALAPPDATA%\\NodeScope.
    """
    if os.environ.get("NODESCOPE_MIHOMO_PATH", "").strip():
        return
    if getattr(sys, "frozen", False):
        exe_name = "mihomo.exe" if sys.platform == "win32" else "mihomo"
        candidate = executable_dir() / exe_name
        if candidate.is_file():
            os.environ["NODESCOPE_MIHOMO_PATH"] = str(candidate)


_wire_bundled_mihomo_env()


def _load_web_runtime():
    import uvicorn
    from web import app

    return uvicorn, app


def _is_nodescope_ready(port: int) -> bool:
    try:
        opener = build_opener(ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{port}/openapi.json", timeout=1.5) as resp:
            if resp.status != 200:
                return False
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            return (data.get("info") or {}).get("title") == "NodeScope"
    except Exception:
        return False


def _pick_port(start: int = 8080, end: int = 8090) -> tuple[int, bool]:
    for port in range(start, end + 1):
        if _is_nodescope_ready(port):
            return port, True
    for port in range(start, end + 1):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", port))
            return port, False
        except OSError:
            continue
        finally:
            sock.close()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1]), False
    finally:
        sock.close()


def _open_window(url: str) -> None:
    if sys.platform == "win32":
        for env_key in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
            base = os.environ.get(env_key, "").strip()
            if not base:
                continue
            for rel in ("Microsoft/Edge/Application/msedge.exe", "Google/Chrome/Application/chrome.exe"):
                exe = Path(base) / rel
                if exe.is_file():
                    try:
                        subprocess.Popen([str(exe), f"--app={url}", "--window-size=1320,880"])
                        return
                    except OSError:
                        pass
    webbrowser.open(url)


def _verify_core_runtime_dependencies(*, require_mihomo: bool = False) -> tuple[bool, str]:
    """Verify dynamically imported runtime dependencies before passing --self-test."""
    frozen = bool(getattr(sys, "frozen", False))

    try:
        from ruamel.yaml import YAML

        parsed = YAML().load("proxies: []")
        if parsed is None or parsed.get("proxies") != []:
            return False, "ruamel.yaml failed to parse minimal mapping"
    except Exception as exc:
        return False, f"ruamel.yaml check failed: {type(exc).__name__}: {exc}"

    try:
        import dns.rdata
        import dns.rdataclass
        import dns.rdatatype

        for rdtype, expected_name in ((dns.rdatatype.A, "A"), (dns.rdatatype.TXT, "TXT")):
            rdata_cls = dns.rdata.get_rdata_class(dns.rdataclass.IN, rdtype)
            if rdata_cls is None or rdata_cls.__name__ != expected_name:
                return False, f"dns.rdtypes handler missing for {expected_name} (got {getattr(rdata_cls, '__name__', None)})"
    except Exception as exc:
        return False, f"dnspython rdata check failed: {type(exc).__name__}: {exc}"

    cffi_available = False
    try:
        import _cffi_backend  # noqa: F401

        cffi_available = True
    except ImportError as exc:
        if frozen:
            return False, f"_cffi_backend missing in frozen bundle: {exc}"

    if frozen or cffi_available:
        try:
            import curl_cffi
            import curl_cffi.curl

            handle = curl_cffi.Curl()
            try:
                cacert_path = Path(curl_cffi.curl.DEFAULT_CACERT)
            finally:
                handle.close()
            if not cacert_path.is_file():
                return False, f"curl_cffi DEFAULT_CACERT missing: {cacert_path}"
        except Exception as exc:
            return False, f"curl_cffi check failed: {type(exc).__name__}: {exc}"

    if frozen:
        try:
            from zoneinfo import ZoneInfo

            ZoneInfo("Asia/Tokyo")
        except Exception as exc:
            return False, f"tzdata/ZoneInfo check failed in frozen bundle: {type(exc).__name__}: {exc}"

    if frozen or require_mihomo:
        try:
            from core.ephemeral_mihomo import find_mihomo_binary

            mihomo_bin = find_mihomo_binary()
            if mihomo_bin is None or not Path(mihomo_bin).is_file():
                return False, "bundled mihomo binary not found"
            proc = subprocess.run(
                [str(mihomo_bin), "-v"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            if proc.returncode != 0:
                return False, f"mihomo -v exited with code {proc.returncode}"
        except Exception as exc:
            return False, f"mihomo binary verification failed: {type(exc).__name__}: {exc}"

    return True, "ok"


def run_self_test(*, require_mihomo: bool = False) -> int:
    """Verify dynamic runtime modules, start server on loopback, check UI & API, then exit 0."""
    _wire_bundled_mihomo_env()
    deps_ok, reason = _verify_core_runtime_dependencies(require_mihomo=require_mihomo)
    if not deps_ok:
        print(f"FAIL: {reason}", file=sys.stderr)
        return 1

    uvicorn, app = _load_web_runtime()
    port, _ = _pick_port(18910, 18930)
    config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    opener = build_opener(ProxyHandler({}))
    try:
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline:
            if _is_nodescope_ready(port):
                break
            time.sleep(0.2)
        else:
            print("FAIL: portable server did not become ready in time", file=sys.stderr)
            return 1

        with opener.open(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            html = resp.read().decode("utf-8", errors="ignore")
            if resp.status != 200 or "subscription-url-input" not in html or "Claude 严选专栏" not in html:
                print("FAIL: main UI response incomplete", file=sys.stderr)
                return 1
        print(f"PASS: portable NodeScope verified on 127.0.0.1:{port}")
        return 0
    finally:
        server.should_exit = True
        thread.join(timeout=5)


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    _wire_bundled_mihomo_env()
    if "--self-test" in args:
        return run_self_test(require_mihomo="--require-mihomo" in args)

    uvicorn, app = _load_web_runtime()
    no_browser = "--no-browser" in args
    port, already_running = _pick_port()
    url = f"http://127.0.0.1:{port}/"
    if already_running:
        print(f"检测到已有运行中的 NodeScope 服务，正在打开：{url}")
        if not no_browser:
            _open_window(url)
        return 0

    print("==========================================================")
    print("  NodeScope · 节点透镜（独立桌面版）")
    print(f"  本地地址: {url}")
    print("  提示: 面板将自动弹出；检测期间请保持此窗口开启，关闭窗口即彻底退出。")
    print("==========================================================", flush=True)

    if not no_browser:
        def _wait_and_open():
            for _ in range(50):
                if _is_nodescope_ready(port):
                    _open_window(url)
                    return
                time.sleep(0.2)

        threading.Thread(target=_wait_and_open, daemon=True).start()

    uvicorn.run(app, host="127.0.0.1", port=port, log_level="info")
    return 0


def _wait_briefly_if_interactive(argv: list[str], seconds: float = 6.0) -> None:
    if "--self-test" in argv or "--no-browser" in argv:
        return
    try:
        if sys.stdin is not None and sys.stdin.isatty() and sys.stdout is not None and sys.stdout.isatty():
            print(f"窗口将在 {int(seconds)} 秒后自动关闭（按回车立即退出）…", file=sys.stderr, flush=True)
            reader = threading.Thread(target=sys.stdin.readline, daemon=True)
            reader.start()
            reader.join(timeout=seconds)
    except Exception:
        pass


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(
            f"[NodeScope] 独立桌面版启动失败 ({type(exc).__name__}): {exc}\n"
            "若解压在受保护目录（如 Program Files），请尝试移至桌面或普通文件夹后重试。",
            file=sys.stderr,
            flush=True,
        )
        _wait_briefly_if_interactive(sys.argv[1:])
        raise SystemExit(1)
