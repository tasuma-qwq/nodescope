"""Offline tests for unified paths, batch_runner, launch_ui, portable_entry and check_release."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace

import pytest

from core import paths
from core.batch_runner import build_failed_node_data, build_node_data
import portable_entry
import scripts.check_release as check_release
import scripts.launch_ui as launch_ui


def test_paths_distinguish_source_and_frozen_pyinstaller_modes(monkeypatch, tmp_path):
    assert paths.is_frozen() is False
    assert (paths.bundle_root() / "templates" / "index.html").is_file()
    assert paths.runtime_root() == paths.bundle_root()

    fake_meipass = tmp_path / "_internal"
    fake_exe = tmp_path / "app" / "NodeScope.exe"
    fake_meipass.mkdir(parents=True, exist_ok=True)
    fake_exe.parent.mkdir(parents=True, exist_ok=True)
    fake_exe.touch()

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(fake_meipass), raising=False)
    monkeypatch.setattr(sys, "executable", str(fake_exe))

    assert paths.is_frozen() is True
    assert paths.bundle_root() == fake_meipass.resolve()
    assert paths.executable_dir() == fake_exe.parent.resolve()
    assert paths.runtime_root() == fake_exe.parent.resolve()


def test_runtime_root_falls_back_when_frozen_exe_dir_is_read_only(monkeypatch, tmp_path):
    fake_meipass = tmp_path / "ProgramFiles" / "NodeScope" / "_internal"
    fake_exe = tmp_path / "ProgramFiles" / "NodeScope" / "NodeScope.exe"
    fake_appdata = tmp_path / "LocalAppData"
    fake_meipass.mkdir(parents=True, exist_ok=True)
    fake_exe.parent.mkdir(parents=True, exist_ok=True)
    fake_exe.touch()

    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(fake_meipass), raising=False)
    monkeypatch.setattr(sys, "executable", str(fake_exe))
    monkeypatch.setenv("LOCALAPPDATA", str(fake_appdata))

    readonly_dir = fake_exe.parent.resolve()
    real_probe = paths._is_dir_writable
    monkeypatch.setattr(
        paths,
        "_is_dir_writable",
        lambda d: False if d.resolve() == readonly_dir else real_probe(d),
    )

    resolved = paths.runtime_root()
    assert resolved == (fake_appdata / "NodeScope").resolve()
    assert resolved.is_dir()

    # Also verify _is_dir_writable returns False on OSError / missing directory
    assert real_probe(tmp_path / "does-not-exist") is False

    def deny_temp(*args, **kwargs):
        raise PermissionError("Access denied")

    monkeypatch.setattr(tempfile, "NamedTemporaryFile", deny_temp)
    assert real_probe(readonly_dir) is False


def test_portable_entry_wires_bundled_mihomo_and_verifies_deps(monkeypatch, tmp_path):
    fake_exe = tmp_path / "ProgramFiles" / "NodeScope" / "NodeScope.exe"
    fake_exe.parent.mkdir(parents=True)
    fake_exe.touch()
    mihomo_name = "mihomo.exe" if sys.platform == "win32" else "mihomo"
    fake_mihomo = fake_exe.parent / mihomo_name
    fake_mihomo.write_bytes(b"placeholder")

    monkeypatch.delenv("NODESCOPE_MIHOMO_PATH", raising=False)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", str(fake_exe))
    portable_entry._wire_bundled_mihomo_env()
    assert os.environ.get("NODESCOPE_MIHOMO_PATH") == str(fake_mihomo)

    # Unfrozen --require-mihomo check verifies mihomo -v exit code
    monkeypatch.setattr(sys, "frozen", False, raising=False)
    import core.ephemeral_mihomo as ephemeral_mihomo

    monkeypatch.setattr(ephemeral_mihomo, "find_mihomo_binary", lambda: None)
    ok, reason = portable_entry._verify_core_runtime_dependencies(require_mihomo=True)
    assert ok is False and "mihomo" in reason

    monkeypatch.setattr(ephemeral_mihomo, "find_mihomo_binary", lambda: fake_mihomo)
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: SimpleNamespace(returncode=0))
    ok2, reason2 = portable_entry._verify_core_runtime_dependencies(require_mihomo=True)
    assert ok2 is True and reason2 == "ok"

    # --self-test never blocks in interactive crash pause helper
    portable_entry._wait_briefly_if_interactive(["--self-test"], seconds=30.0)


def test_batch_runner_builds_consistent_daily_and_claude_fields():
    ok = build_node_data(
        0,
        "JP Airport 01",
        {"name": "JP Airport 01", "type": "ss", "password": "secret"},
        {
            "ip": "8.8.8.8",
            "source": "ippure",
            "pure_score": "42%",
            "ip_attr": "机房",
            "ip_src": "广播",
            "geo": "Tokyo, JP",
            "is_datacenter": True,
            "dnsbl_blacklisted": False,
        },
        delay_ms=95,
        blocked_cidrs=[],
    )
    assert ok["daily_grade"]["daily_status"] == "good"
    assert ok["claude_audit"]["verdict"] == "veto"
    assert ok["delay_ms"] == 95

    failed = build_failed_node_data(1, "Broken Node", {"name": "Broken Node"}, "timeout")
    assert failed["daily_grade"]["daily_status"] == "bad"
    assert failed["claude_audit"]["verdict"] == "unknown"


def test_launch_ui_falls_back_to_tsinghua_mirror_and_opens_window(tmp_path):
    created = []
    commands = []

    class FakeBuilder:
        def create(self, target):
            created.append(target)
            py = launch_ui.venv_python(tmp_path)
            py.parent.mkdir(parents=True, exist_ok=True)
            py.touch()

    # Sequence: import probe fails (1) -> default pip fails (1) -> mirror pip succeeds (0)
    return_codes = iter([1, 1, 0])

    def fake_run(cmd, **kwargs):
        commands.append(cmd)
        return SimpleNamespace(returncode=next(return_codes))

    opened = []
    ready_state = {"up": False}

    def fake_spawner(root, python, port):
        ready_state["up"] = True
        return SimpleNamespace(poll=lambda: None)

    rc = launch_ui.main(
        [],
        root=tmp_path,
        runner=fake_run,
        builder=FakeBuilder(),
        spawner=fake_spawner,
        opener=lambda url: opened.append(url),
        ready_fn=lambda p: ready_state["up"] and p == 8080,
        free_fn=lambda p: p == 8080,
    )
    assert rc == 0
    assert created == [tmp_path / ".venv"]
    assert any(launch_ui.TSINGHUA_MIRROR in cmd for cmd in commands)
    assert opened == ["http://127.0.0.1:8080/"]


def test_launch_ui_closes_log_handles_and_terminates_hung_process(monkeypatch, tmp_path):
    captured_handles = []

    def fake_popen(cmd, **kwargs):
        out_h = kwargs["stdout"]
        err_h = kwargs["stderr"]
        assert not out_h.closed and not err_h.closed
        captured_handles.extend([out_h, err_h])
        return SimpleNamespace(poll=lambda: None)

    monkeypatch.setattr(subprocess, "Popen", fake_popen)
    launch_ui.start_background_server(tmp_path, tmp_path / "python", 8080)
    assert len(captured_handles) == 2
    assert all(h.closed for h in captured_handles)

    # Also verify handles close cleanly when Popen raises OSError
    err_handles = []

    def failing_popen(cmd, **kwargs):
        err_handles.extend([kwargs["stdout"], kwargs["stderr"]])
        raise OSError("spawn failed")

    monkeypatch.setattr(subprocess, "Popen", failing_popen)
    with pytest.raises(OSError):
        launch_ui.start_background_server(tmp_path, tmp_path / "python", 8080)
    assert len(err_handles) == 2 and all(h.closed for h in err_handles)

    # Verify hung background process is terminated on readiness timeout
    py = launch_ui.venv_python(tmp_path)
    py.parent.mkdir(parents=True, exist_ok=True)
    py.touch()
    terminated = []
    hung_proc = SimpleNamespace(
        poll=lambda: None,
        terminate=lambda: terminated.append(True),
        wait=lambda timeout=None: 0,
    )
    rc = launch_ui.main(
        ["--no-browser"],
        root=tmp_path,
        runner=lambda *a, **kw: SimpleNamespace(returncode=0),
        spawner=lambda *a: hung_proc,
        ready_fn=lambda p: False,
        free_fn=lambda p: p == 8080,
        timeout_seconds=0.05,
    )
    assert rc == 1
    assert terminated == [True]


def test_launch_ui_reuses_already_running_instance_without_spawning(tmp_path):
    opened = []
    rc = launch_ui.main(
        [],
        root=tmp_path,
        spawner=lambda *a: (_ for _ in ()).throw(AssertionError("must not spawn second server")),
        opener=lambda url: opened.append(url),
        ready_fn=lambda p: p == 8082,
        free_fn=lambda p: False,
    )
    assert rc == 0
    assert opened == ["http://127.0.0.1:8082/"]


def test_cmd_and_ps1_launchers_enforce_encoding_and_arg_safety():
    root = Path(__file__).resolve().parents[1]
    cmd_names = ("start.cmd", "start-ui.cmd", "一键检测当前订阅.cmd", "启动可视化面板.cmd")
    for name in cmd_names:
        raw = (root / name).read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"{name} must not have UTF-8 BOM"
        assert b"\r\n" in raw and b"\n" not in raw.replace(b"\r\n", b""), f"{name} must use CRLF"
        assert all(byte < 128 for byte in raw), f"{name} must be pure ASCII"

    start_cmd = (root / "start.cmd").read_text(encoding="ascii")
    assert 'if not "%~1"=="" set "NO_PAUSE=1"' in start_cmd
    assert 'if "%ERRORLEVEL%"=="0"' in start_cmd
    assert "errorlevel 1" not in start_cmd.lower()

    for wrapper, target in (("一键检测当前订阅.cmd", "start.cmd"), ("启动可视化面板.cmd", "start-ui.cmd")):
        txt = (root / wrapper).read_text(encoding="ascii")
        assert f"%~dp0{target}" in txt and "%*" in txt
        assert "call " not in txt.lower()

    ps1_bytes = (root / "scripts" / "launch_web.ps1").read_bytes()
    assert ps1_bytes.startswith(b"\xef\xbb\xbf")
    assert b"\r\n" in ps1_bytes and b"\n" not in ps1_bytes.replace(b"\r\n", b"")
    ps1_text = ps1_bytes.decode("utf-8-sig")
    assert "sys.version_info < (3, 10)" in ps1_text and "$LASTEXITCODE -eq 0" in ps1_text

    gitattributes = (root / ".gitattributes").read_text(encoding="utf-8")
    assert "*.cmd text eol=crlf" in gitattributes
    assert "*.ps1 text eol=crlf" in gitattributes


def test_check_release_enforces_uri_path_encoding_and_case_link_rules(tmp_path):
    # Clean files pass
    (tmp_path / "README.md").write_text(
        "# Demo\n\nSee [Guide](docs/Guide.md).\n\n"
        "```markdown\n[IgnoredInFence](missing.md)\n```\n\n"
        "Example: `vless://YOUR_UUID@example.com:443` and "
        "C:\\" + "Users\\YourName\\config.yaml\n",
        encoding="utf-8",
    )
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "Guide.md").write_text("Link back [README](../README.md)\n", encoding="utf-8")
    (tmp_path / "ok.cmd").write_bytes(b"@echo off\r\necho ok\r\n")
    (tmp_path / "ok.ps1").write_bytes(b"\xef\xbb\xbfWrite-Host '\xe4\xb8\xad\xe6\x96\x87'\r\n")
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    real_like_uri = "trojan" + "://" + "secPass99@hk1.provider-node.net:443#HK"
    (tests_dir / "test_sample.py").write_text(f'URI = "{real_like_uri}"\n', encoding="utf-8")

    clean_paths = [
        Path("README.md"),
        Path("docs/Guide.md"),
        Path("ok.cmd"),
        Path("ok.ps1"),
        Path("tests/test_sample.py"),
    ]
    assert check_release.scan_tracked_files(clean_paths, root=tmp_path, check_project_layout=False) == []

    # Violations outside tests/ are caught without echoing sensitive payload
    personal_win_path = "C:\\" + "Users\\" + "realperson\\AppData\\config.yaml"
    (tmp_path / "leak.md").write_text(
        f"Leak URI: {real_like_uri}\n"
        f"Leak path: {personal_win_path}\n"
        "Wrong case link: [wrong](docs/guide.md)\n",
        encoding="utf-8",
    )
    (tmp_path / "bom.cmd").write_bytes(b"\xef\xbb\xbf@echo off\r\n")
    (tmp_path / "lf.cmd").write_bytes(b"@echo off\necho bad\n")
    (tmp_path / "nobom.ps1").write_bytes("Write-Host '中文'\r\n".encode("utf-8"))

    bad_paths = clean_paths + [
        Path("leak.md"),
        Path("bom.cmd"),
        Path("lf.cmd"),
        Path("nobom.ps1"),
    ]
    issues = check_release.scan_tracked_files(bad_paths, root=tmp_path, check_project_layout=False)
    joined = "\n".join(issues)
    assert "credential-like proxy URI: leak.md:1" in joined
    assert "personal user path content: leak.md:2" in joined
    assert "broken local link: leak.md -> docs/guide.md" in joined
    assert "UTF-8 BOM forbidden in .cmd file: bom.cmd" in joined
    assert "non-CRLF line endings in .cmd file: lf.cmd" in joined
    assert "missing UTF-8 BOM in non-ASCII .ps1 file: nobom.ps1" in joined
    assert "secPass99" not in joined and "realperson" not in joined
