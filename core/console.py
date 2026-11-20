"""Keep diagnostic output from breaking requests on Windows GBK terminals."""
from __future__ import annotations

import sys


def configure_unicode_output(streams=None) -> None:
    for stream in (sys.stdout, sys.stderr) if streams is None else streams:
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="backslashreplace")
