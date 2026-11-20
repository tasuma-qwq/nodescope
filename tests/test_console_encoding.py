"""Windows-style GBK output must not crash requests containing node emoji."""
from __future__ import annotations

import io
import os
from pathlib import Path
import subprocess
import sys

from core.console import configure_unicode_output


def test_gbk_output_is_reconfigured_before_unicode_diagnostics():
    buffer = io.BytesIO()
    stream = io.TextIOWrapper(buffer, encoding="gbk")
    configure_unicode_output([stream])
    stream.write("代理组 🔰 自动选择")
    stream.flush()
    assert buffer.getvalue().decode("utf-8") == "代理组 🔰 自动选择"


def test_web_startup_and_selector_logging_work_with_gbk_environment():
    root = Path(__file__).resolve().parents[1]
    code = (
        "import web; from routers.api import _resolve_selector; "
        "name='\\U0001f530 自动选择'; "
        "result=_resolve_selector({name:{'type':'Selector','all':['Demo']}},'', ['Demo']); "
        "print(result)"
    )
    env = {**os.environ, "PYTHONIOENCODING": "gbk", "PYTHONUTF8": "0"}
    run = subprocess.run([sys.executable, "-c", code], cwd=root, env=env, capture_output=True, timeout=15)
    assert run.returncode == 0, run.stderr.decode("utf-8", errors="replace")
    assert "🔰 自动选择" in run.stdout.decode("utf-8")
