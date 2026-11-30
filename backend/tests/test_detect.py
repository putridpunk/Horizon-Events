from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.collectors import detect
from app.collectors.detect import EVTX_MAGIC, UnsupportedFile, detect_source_type, evtx_to_xml
from app.database.connection import get_session
from app.main import app

SAMPLES = Path(__file__).resolve().parents[2] / "sample_logs"


@pytest.mark.parametrize("name,expected", [
    ("linux_auth.log", "linux_auth"), ("linux_syslog.log", "linux_syslog"), ("windows_events.xml", "windows"),
    ("custom.json", "json"), ("app.log", "application"), ("slow_spray.log", "linux_auth")])
def test_the_sample_logs_are_recognised(name, expected):
    assert detect_source_type(name, (SAMPLES / name).read_bytes()) == expected


def test_detection_looks_at_the_content_before_the_name():
    ssh = b"Nov 23 14:20:31 web01 sshd[9]: Failed password for root from 1.1.1.1 port 22 ssh2\n"
    assert detect_source_type("whatever.txt", ssh) == "linux_auth"
    assert detect_source_type("whatever.txt", b'{"timestamp": "2026-11-23T10:00:00", "message": "x"}\n') == "json"
    assert detect_source_type("x.log", b"\xef\xbb\xbf<Events><Event></Event></Events>") == "windows"
    assert detect_source_type("x.log", b"Nov 23 14:20:31 web01 cron[9]: job done\n") == "linux_syslog"


def test_unknown_content_falls_back_by_name_then_to_application():
    assert detect_source_type("data.jsonl", b"not json at all") == "json"
    assert detect_source_type("export.xml", b"plain text") == "windows"
    assert detect_source_type("notes.txt", b"just some words") == "application"
    assert detect_source_type("empty.log", b"") == "application"


def test_an_evtx_file_is_recognised_by_its_first_bytes():
    assert detect_source_type("Security.evtx", EVTX_MAGIC + b"\x00" * 100) == "windows"
    assert detect_source_type("renamed.txt", EVTX_MAGIC + b"\x00" * 100) == "windows"


def test_evtx_needs_windows(monkeypatch):
    monkeypatch.setattr(detect.sys, "platform", "linux")
    with pytest.raises(UnsupportedFile, match="only be read on Windows"):
        evtx_to_xml(EVTX_MAGIC)


def test_evtx_is_turned_into_xml_by_windows_and_the_temporary_file_is_removed(monkeypatch):
    monkeypatch.setattr(detect.sys, "platform", "win32")
    seen = {}

    def fake(args, timeout):
        seen["args"], seen["existed"] = args, Path(args[2]).exists()
        return 0, "<Event><System/></Event>"
    monkeypatch.setattr(detect, "run_command", fake)
    out = evtx_to_xml(EVTX_MAGIC + b"data")
    assert out == b"<Events><Event><System/></Event></Events>"
    assert seen["args"][:2] == ["wevtutil", "qe"] and seen["args"][3:] == ["/lf:true", "/f:xml"] and seen["existed"]
    assert not Path(seen["args"][2]).exists()


def test_evtx_failures_are_explained(monkeypatch):
    monkeypatch.setattr(detect.sys, "platform", "win32")
    monkeypatch.setattr(detect, "run_command", lambda args, timeout: (15007, ""))
    with pytest.raises(UnsupportedFile, match="could not read"):
        evtx_to_xml(EVTX_MAGIC)

    def slow(args, timeout):
        raise TimeoutError("wevtutil timed out")
    monkeypatch.setattr(detect, "run_command", slow)
    with pytest.raises(UnsupportedFile, match="too long"):
        evtx_to_xml(EVTX_MAGIC)


@pytest.fixture
def client(engine):
    def override():
        with Session(engine, expire_on_commit=False) as s:
            yield s
    app.dependency_overrides[get_session] = override
    yield TestClient(app)
    app.dependency_overrides.clear()


def test_importing_without_a_type_finds_it_and_says_which(client):
    r = client.post("/api/imports", files={"file": ("linux_auth.log", (SAMPLES / "linux_auth.log").read_bytes())})
    assert r.status_code == 200 and r.json()["source_type"] == "linux_auth" and r.json()["imported"] > 0
    r = client.post("/api/imports", files={"file": ("w.xml", (SAMPLES / "windows_events.xml").read_bytes())},
                    data={"source_type": "auto"})
    assert r.status_code == 200 and r.json()["source_type"] == "windows"


def test_a_chosen_type_is_still_respected(client):
    r = client.post("/api/imports", files={"file": ("linux_auth.log", (SAMPLES / "linux_auth.log").read_bytes())},
                    data={"source_type": "linux_syslog"})
    assert r.status_code == 200 and r.json()["source_type"] == "linux_syslog"


def test_an_unknown_type_is_refused(client):
    r = client.post("/api/imports", files={"file": ("a.log", b"x")}, data={"source_type": "nope"})
    assert r.status_code == 422 and "auto" in r.json()["detail"]


def test_an_evtx_upload_is_read_through_windows(client, monkeypatch):
    monkeypatch.setattr(detect.sys, "platform", "win32")
    xml = (SAMPLES / "windows_events.xml").read_text(encoding="utf-8")
    inner = xml.split("<Events>", 1)[1].rsplit("</Events>", 1)[0]
    monkeypatch.setattr(detect, "run_command", lambda args, timeout: (0, inner))
    r = client.post("/api/imports", files={"file": ("Security.evtx", EVTX_MAGIC + b"\x00" * 64)})
    assert r.status_code == 200 and r.json()["source_type"] == "windows" and r.json()["imported"] > 0


def test_an_evtx_upload_off_windows_is_refused_politely(client, monkeypatch):
    monkeypatch.setattr(detect.sys, "platform", "linux")
    r = client.post("/api/imports", files={"file": ("Security.evtx", EVTX_MAGIC + b"\x00" * 64)})
    assert r.status_code == 415 and "Windows" in r.json()["detail"]
