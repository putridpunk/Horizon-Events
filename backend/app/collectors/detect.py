"""Work out what kind of log a file is from its name and content, so it can be imported without choosing a type.

Also reads Windows .evtx files (the binary event logs) by asking Windows to turn them into XML. That needs Windows;
nothing else in the app does.
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile

from app.system.winutil import run_command

EVTX_MAGIC = b"ElfFile\x00"
EVTX_TIMEOUT_SECONDS = 180
_SYSLOG_LINE = re.compile(r"^(?:\w{3}\s+\d{1,2}\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT[\d:.]+\S*)\s+\S+\s+([\w./-]+)(?:\[\d+\])?:", re.M)
_AUTH_PROGRAMS = {"sshd", "sudo", "su", "login", "passwd", "useradd", "usermod", "groupadd", "gdm-password", "polkitd"}


class UnsupportedFile(ValueError):
    """A file that cannot be imported; the message is shown to the user."""


def is_evtx(content: bytes) -> bool:
    return content.startswith(EVTX_MAGIC)


def detect_source_type(filename: str, content: bytes) -> str:
    """One of the import source types (`windows` for .evtx too: see `evtx_to_xml`). Falls back to `application`."""
    if is_evtx(content):
        return "windows"
    text = content[:200_000].decode("utf-8", errors="replace").replace("\x00", "").lstrip("\ufeff")
    head = text.lstrip()
    if head.startswith("<") and re.search(r"<Events?\b", head[:4000]):
        return "windows"
    first = next((ln for ln in head.splitlines() if ln.strip()), "")
    if first[:1] in "{[":
        try:
            json.loads(first if first.startswith("{") else head)
            return "json"
        except ValueError:
            pass
    programs = {m.group(1).split("/")[-1].lower() for m in _SYSLOG_LINE.finditer(head[:50_000])}
    if programs:
        return "linux_auth" if programs & _AUTH_PROGRAMS else "linux_syslog"
    name = filename.lower()
    if name.endswith((".json", ".jsonl", ".ndjson")):
        return "json"
    if name.endswith(".xml"):
        return "windows"
    return "application"


def evtx_to_xml(content: bytes) -> bytes:
    """The events of a .evtx file as XML with a root element, as the Windows collector expects."""
    if sys.platform != "win32":
        raise UnsupportedFile("Windows event log files (.evtx) can only be read on Windows. Export them as XML first.")
    handle, path = tempfile.mkstemp(suffix=".evtx")
    try:
        with os.fdopen(handle, "wb") as fh:
            fh.write(content)
        code, out = run_command(["wevtutil", "qe", path, "/lf:true", "/f:xml"], timeout=EVTX_TIMEOUT_SECONDS)
    except TimeoutError:
        raise UnsupportedFile("Reading this event log took too long.") from None
    except OSError:
        raise UnsupportedFile("Windows could not be asked to read this event log.") from None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    if code != 0 and not out.strip():
        raise UnsupportedFile("Windows could not read this file as an event log.")
    return ("<Events>" + out + "</Events>").encode("utf-8")
