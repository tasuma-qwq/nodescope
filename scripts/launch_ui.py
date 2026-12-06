"""One-click visual UI launcher for source / ZIP downloads.

Automatically prepares .venv + requirements.txt (falling back to Tsinghua PyPI
mirror if default PyPI fails), starts the local FastAPI backend on loopback
127.0.0.1:8080..8090, and opens an app-mode desktop window.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from urllib.request import ProxyHandler, build_opener
import venv
import webbrowser

ROOT = Path(__file__).resolve().parents[1]
TSINGHUA_MIRROR = "https://pypi.tuna.tsinghua.edu.cn/simple"


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def venv_python(root: Path) -> Path:
    return root / ".venv" / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")


def is_nodescope_ready(port: int) -> bool:
    try:
        opener = build_opener(ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{port}/openapi.json", timeout=1.5) as resp:
            if resp.status != 200:
                return False
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            return (data.get("info") or {}).get("title") == "NodeScope"
    except Exception:
        return False


def is_port_free(port: int) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        sock.close()


def select_port(ports=range(8080, 8091), *, ready_fn=is_nodescope_ready, free_fn=is_port_free):
    """Return (port, already_running) for 8080..8090."""
    for port in ports:
        if ready_fn(port):
            return port, True
    for port in ports:
        if free_fn(port):
            return port, False
    return None, False


def find_app_browser() -> str | None:
    if sys.platform != "win32":
        return None
    candidates = []
    for env_key in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        base = os.environ.get(env_key, "").strip()
        if not base:
            continue
        candidates.extend([
            Path(base) / "Microsoft/Edge/Application/msedge.exe",
            Path(base) / "Google/Chrome/Application/chrome.exe",
        ])
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


def open_app_window(url: str) -> None:
    browser = find_app_browser()
    if browser:
        try:
            subprocess.Popen([browser, f"--app={url}", "--window-size=1320,880"])
            return
        except OSError:
            pass
    webbrowser.open(url)


def ensure_web_venv(root: Path = ROOT, *, runner=subprocess.run, builder=None) -> Path:
    python = venv_python(root)
    if not python.is_file():
        print("首次运行：正在创建项目专用 Python 环境 (.venv)…", flush=True)
        (builder or venv.EnvBuilder(with_pip=True)).create(root / ".venv")

    probe = runner(
        [str(python), "-c", "import web, uvicorn, fastapi, aiohttp, yaml"],
        cwd=root,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if probe.returncode != 0:
        req = str(root / "requirements.txt")
        print("正在安装面板所需依赖（首次需联网）…", flush=True)
        install = runner(
            [str(python), "-m", "pip", "install", "--disable-pip-version-check", "-r", req],
            cwd=root,
        )
        if install.returncode != 0:
            print("默认软件源连接较慢，正在自动切换清华镜像源重试…", flush=True)
            retry = runner(
                [
                    str(python), "-m", "pip", "install",
                    "--disable-pip-version-check", "-i", TSINGHUA_MIRROR, "-r", req,
                ],
                cwd=root,
            )
            if retry.returncode != 0:
                raise RuntimeError("依赖安装失败，请检查网络连通性后重试。")
    return python


def start_background_server(root: Path, python: Path, port: int) -> subprocess.Popen:
    work_dir = root / "work"
    work_dir.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0
    with (work_dir / "web-desktop.out.log").open("ab") as out_file, (
        work_dir / "web-desktop.err.log"
    ).open("ab") as err_file:
        return subprocess.Popen(
            [str(python), "-m", "uvicorn", "web:app", "--host", "127.0.0.1", "--port", str(port)],
            cwd=root,
            stdout=out_file,
            stderr=err_file,
            env=env,
            creationflags=creationflags,
        )


def _terminate_hung_process(proc) -> None:
    if proc is None:
        return
    try:
        if proc.poll() is not None:
            return
        proc.terminate()
        wait_fn = getattr(proc, "wait", None)
        if callable(wait_fn):
            try:
                wait_fn(timeout=2.0)
            except Exception:
                kill_fn = getattr(proc, "kill", None)
                if callable(kill_fn):
                    kill_fn()
    except Exception:
        pass


def main(
    argv=None,
    *,
    root: Path = ROOT,
    runner=subprocess.run,
    builder=None,
    spawner=start_background_server,
    opener=open_app_window,
    ready_fn=is_nodescope_ready,
    free_fn=is_port_free,
    timeout_seconds: float = 25.0,
) -> int:
    _configure_stdio()
    args = list(sys.argv[1:] if argv is None else argv)
    no_browser = "--no-browser" in args
    check_only = "--check" in args

    if sys.version_info < (3, 10):
        print("需要 Python 3.10 或更新版本（或前往 GitHub Releases 下载免装独立版 NodeScope-Windows-x64.zip）。")
        return 1

    if check_only:
        port, running = select_port(ready_fn=ready_fn, free_fn=free_fn)
        print(json.dumps({"ok": port is not None, "port": port, "already_running": running}))
        return 0 if port is not None else 1

    try:
        port, already_running = select_port(ready_fn=ready_fn, free_fn=free_fn)
        if port is None:
            print("本地端口 8080-8090 均被占用，请释放其中一个端口后重试。")
            return 1

        if not already_running:
            python = ensure_web_venv(root, runner=runner, builder=builder)
            print(f"正在启动 NodeScope 本地检测面板 (http://127.0.0.1:{port}/)…", flush=True)
            proc = spawner(root, python, port)
            deadline = time.monotonic() + timeout_seconds
            ready = False
            while time.monotonic() < deadline:
                if ready_fn(port):
                    ready = True
                    break
                if proc is not None and proc.poll() is not None:
                    break
                time.sleep(0.35)
            if not ready:
                _terminate_hung_process(proc)
                print(f"面板服务未能就绪，请检查日志：{root / 'work' / 'web-desktop.err.log'}")
                return 1

        url = f"http://127.0.0.1:{port}/"
        print(f"NodeScope 面板已就绪：{url}", flush=True)
        if not no_browser:
            opener(url)
        return 0
    except Exception as exc:
        print(f"启动失败：{exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
