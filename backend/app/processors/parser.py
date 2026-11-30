"""Format-specific parsers. Each returns an intermediate dict or None if unparseable."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

_SYSLOG = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d\d:\d\d:\d\d)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s:\[]+)(?:\[\d+\])?:\s*(?P<msg>.*)$")

_IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
_FAILED_INVALID = re.compile(rf"Failed \w+ for invalid user (?P<user>\S+) from {_IP}")
_INVALID_USER = re.compile(rf"Invalid user (?P<user>\S+) from {_IP}")
_FAILED = re.compile(rf"Failed \w+ for (?P<user>\S+) from {_IP}")
_ACCEPTED = re.compile(rf"Accepted \w+ for (?P<user>\S+) from {_IP}")
_SUDO = re.compile(r"^(?P<user>\S+)\s+:\s+.*USER=root\s*;\s*COMMAND=")
_SU = re.compile(r"session opened for user root by (?P<user>\w+)")
_LOCK = re.compile(r"user (?P<user>\S+) \(locked\)|account (?:for )?(?P<user2>\S+) locked|locked out", re.I)
_UNIT_FAIL = re.compile(r"^(?P<svc>[\w@.\-]+?)(?:\.service)?: (?:Failed with result|Main process exited.*status=[1-9]|Failed)")
_UNIT_FAIL2 = re.compile(r"Failed to start (?P<svc>[\w@.\-]+?)(?:\.service)?\b")
_UNIT_START = re.compile(r"^Started (?P<svc>.+?)\.?$")


def _syslog_time(mon: str, day: str, hms: str, now: datetime) -> datetime | None:
    if mon not in _MONTHS:
        return None
    try:
        ts = datetime.strptime(f"{now.year} {_MONTHS[mon]} {int(day)} {hms}", "%Y %m %d %H:%M:%S")
    except ValueError:
        return None
    if ts - now > timedelta(days=1):
        ts = ts.replace(year=ts.year - 1)
    return ts


def _header(line: str, now: datetime) -> dict | None:
    m = _SYSLOG.match(line.strip())
    if not m:
        return None
    ts = _syslog_time(m["mon"], m["day"], m["time"], now)
    if ts is None:
        return None
    return {"timestamp": ts, "host": m["host"], "process": m["proc"], "message": m["msg"], "raw": line.strip()}


def parse_linux_auth(line: str, now: datetime) -> dict | None:
    base = _header(line, now)
    if base is None:
        return None
    msg = base["message"]
    for pattern, hint in ((_FAILED_INVALID, "unknown_user"), (_INVALID_USER, "unknown_user"),
                          (_FAILED, "authentication_failure"), (_ACCEPTED, "authentication_success")):
        m = pattern.search(msg)
        if m:
            base.update(event_hint=hint, username=m["user"], source_ip=m["ip"])
            return base
    m = _SUDO.match(msg) or _SU.search(msg)
    if m:
        base.update(event_hint="privilege_escalation", username=m["user"])
        return base
    m = _LOCK.search(msg)
    if m:
        base.update(event_hint="account_lockout", username=m.group("user") or m.group("user2"))
        return base
    base["event_hint"] = "generic"
    return base


def parse_syslog(line: str, now: datetime) -> dict | None:
    base = _header(line, now)
    if base is None:
        return None
    msg = base["message"]
    m = _UNIT_FAIL.match(msg) or _UNIT_FAIL2.search(msg)
    if m:
        base.update(event_hint="service_failure", service=m["svc"])
        return base
    m = _UNIT_START.match(msg)
    if m and base["process"] == "systemd":
        base.update(event_hint="service_start", service=m["svc"])
        return base
    base["event_hint"] = "generic"
    return base


def _parse_iso(value) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


_WIN_MAP = {
    "4624": "authentication_success", "4625": "authentication_failure", "4740": "account_lockout",
    "4672": "privilege_escalation", "4728": "privilege_escalation", "4732": "privilege_escalation",
    "4756": "privilege_escalation", "7031": "service_failure", "7034": "service_failure",
    "1000": "service_failure", "1102": "log_cleared", "104": "log_cleared", "7045": "service_installed",
    "4697": "service_installed", "4698": "scheduled_task_created", "4648": "explicit_credentials",
    "4104": "powershell_script", "6416": "usb_device",
}

# Short, language-independent descriptions for the events the live collector reads.
_WIN_TEXT = {
    "4624": "Successful logon", "4625": "Failed logon", "4740": "Account locked out",
    "4720": "User account created", "4728": "Member added to a global security group",
    "4732": "Member added to a local security group", "4756": "Member added to a universal security group",
    "7031": "Service terminated unexpectedly", "7034": "Service terminated unexpectedly",
    "1000": "Application crashed", "1102": "Audit log cleared", "104": "Event log cleared",
    "7045": "Service installed", "4697": "Service installed", "4698": "Scheduled task created",
    "4624_rdp": "Remote desktop logon", "4648": "Logon with explicit credentials",
    "4624_ntlm": "Network logon using NTLM", "4104": "PowerShell script block", "6416": "External device recognised",
}
# Events of the newer sources are told apart by the log they come from: the same ID means something else elsewhere.
_SYSMON = {"1": "process_created", "22": "dns_query"}
_DEFENDER = {"1116": "defender_detection", "1117": "defender_detection", "1118": "defender_detection",
             "1119": "defender_detection", "5001": "security_tool_disabled", "5010": "security_tool_disabled",
             "5012": "security_tool_disabled"}
_FIREWALL = {"2003": "firewall_change", "2004": "firewall_change", "2005": "firewall_change",
             "2006": "firewall_change", "2033": "firewall_change"}
_DEFENDER_TEXT = {"5001": "Windows Defender real-time protection was turned off",
                  "5010": "Windows Defender scanning for malware was turned off",
                  "5012": "Windows Defender scanning for viruses was turned off"}
_FIREWALL_TEXT = {"2003": "Windows Firewall setting changed", "2004": "Windows Firewall rule added",
                  "2005": "Windows Firewall rule changed", "2006": "Windows Firewall rule deleted",
                  "2033": "All Windows Firewall rules were deleted"}
_DEFENDER_SEVERITY = {"severe": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}


def _channel_hint(r: dict, eid: str) -> str | None:
    where = f"{r.get('channel', '')} {r.get('provider', '')}".lower()
    if "sysmon" in where:
        return _SYSMON.get(eid)
    if "defender" in where:
        return _DEFENDER.get(eid)
    if "firewall" in where:
        return _FIREWALL.get(eid)
    return None


# For these events TargetUserName is the group; the account of interest is who made the change.
_SUBJECT_FIRST = {"4728", "4732", "4756"}


def parse_windows_record(rec: dict) -> dict | None:
    if not isinstance(rec, dict):
        return None
    r = {str(k).lower(): v for k, v in rec.items()}
    eid = str(r.get("eventid", "")).strip()
    ts = _parse_iso(r.get("timecreated") or r.get("timestamp") or "")
    if not eid or ts is None:
        return None
    hint = _channel_hint(r, eid) or _WIN_MAP.get(eid, "generic")
    if eid in _SUBJECT_FIRST:
        user = r.get("subjectusername") or r.get("targetusername") or None
    else:
        user = r.get("targetusername") or r.get("subjectusername") or r.get("username") or None
    if user in ("-", ""):
        user = None
    ip = r.get("ipaddress") or r.get("sourceip") or None
    if ip in ("-", "::1", ""):
        ip = None
    if eid == "4625" and str(r.get("substatus", "")).lower() == "0xc0000064":
        hint = "unknown_user"
    if eid == "4624" and str(r.get("logontype", "")).strip() == "10":
        hint = "remote_login"  # an interactive sign-in through Remote Desktop
    if eid == "4624" and str(r.get("logontype", "")).strip() == "3" \
            and str(r.get("authenticationpackagename", "")).strip().upper() == "NTLM":
        hint = "ntlm_logon"  # a network sign-in that used NTLM: the protocol pass-the-hash relies on
    out = {
        "timestamp": ts, "host": r.get("computer"), "process": "windows", "event_hint": hint,
        "message": str(r.get("message") or (f"{_WIN_TEXT[eid]} ({eid})" if eid in _WIN_TEXT else f"Windows event {eid}")),
        "raw": " ".join(f"{k}={v}" for k, v in rec.items()),
        "username": user, "source_ip": ip,
    }
    if hint == "service_failure":
        out["service"] = r.get("servicename") or r.get("param1") or r.get("data0")
    if hint in ("service_installed", "scheduled_task_created"):
        name = r.get("servicename") or r.get("taskname") or r.get("param1")
        out["service"] = name
        if name and "message" not in r:
            out["message"] = f"{_WIN_TEXT[eid]}: {name}"
    if hint == "remote_login" and "message" not in r:
        out["message"] = _WIN_TEXT["4624_rdp"]
    if hint == "ntlm_logon" and "message" not in r:
        out["message"] = _WIN_TEXT["4624_ntlm"]
    if hint == "explicit_credentials":
        # 4648: SubjectUserName used the credentials of TargetUserName; the actor is the subject.
        out["username"] = (r.get("subjectusername") or None) if r.get("subjectusername") not in ("-", "") else None
        target = r.get("targetusername")
        if target and "message" not in r:
            out["message"] = f"{_WIN_TEXT['4648']}: {target}"
    if eid in _SUBJECT_FIRST and r.get("targetusername"):
        out["group"] = str(r["targetusername"])
    if hint == "powershell_script":
        script = str(r.get("scriptblocktext") or r.get("data2") or r.get("message") or "")
        out["script"] = script[:4000]
        out["username"] = out.get("username") if out.get("username") else None
        if "message" not in r:
            out["message"] = f"{_WIN_TEXT['4104']}: {' '.join(script.split())[:160]}"
    if hint == "usb_device":
        device = r.get("devicedescription") or r.get("classname") or r.get("deviceid") or ""
        out["device"] = str(device)
        out["username"] = None
        if "message" not in r:
            out["message"] = f"{_WIN_TEXT['6416']}: {device}" if device else _WIN_TEXT["6416"]
    if hint == "process_created":
        command = " ".join(str(r.get("commandline") or "").split())
        image = str(r.get("image") or "")
        out["command"] = command[:2000]
        out["service"] = image.replace("\\", "/").rsplit("/", 1)[-1] or None
        out["username"] = str(r.get("user") or "").rsplit("\\", 1)[-1] or None
        out["message"] = f"Process started: {image}" + (f" {command[:200]}" if command else "")
    if hint == "dns_query":
        name = str(r.get("queryname") or "")
        out["query"] = name
        out["username"] = None
        out["message"] = f"DNS lookup: {name}" if name else "DNS lookup"
    if hint == "defender_detection":
        threat = str(r.get("threat name") or r.get("threatname") or "")
        path = str(r.get("path") or "")
        out["service"] = threat or None
        out["username"] = str(r.get("detection user") or "").rsplit("\\", 1)[-1] or None
        severity = _DEFENDER_SEVERITY.get(str(r.get("severity name") or r.get("severityname") or "").lower())
        if severity:
            out["severity"] = severity
        verb = {"1116": "detected", "1117": "took action on", "1118": "could not act on", "1119": "failed to act on"}[eid]
        out["message"] = f"Windows Defender {verb} {threat or 'a threat'}" + (f" in {path}" if path else "")
    if hint == "security_tool_disabled":
        out["message"] = _DEFENDER_TEXT[eid]
        out["username"] = None
    if hint == "firewall_change":
        rule = str(r.get("rulename") or "")
        out["service"] = rule or None
        who = str(r.get("modifyinguser") or "")
        out["username"] = who if who and not who.startswith("S-1-") else None
        out["message"] = _FIREWALL_TEXT[eid] + (f": {rule}" if rule else "")
    return out


_APP = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d)\S*\s+(?P<lvl>DEBUG|INFO|WARN(?:ING)?|ERROR|CRITICAL|FATAL)\s+"
    r"(?:\[(?P<svc>[^\]]+)\]\s+)?(?P<msg>.*)$")
_APP_USER = re.compile(r"user[= ](?P<u>\w+)", re.I)
_APP_IP = re.compile(r"(?:ip[= ]|from )(?P<ip>\d{1,3}(?:\.\d{1,3}){3})", re.I)


def parse_app_line(line: str) -> dict | None:
    m = _APP.match(line.strip())
    if not m:
        return None
    ts = _parse_iso(m["ts"].replace(" ", "T"))
    if ts is None:
        return None
    lvl, msg = m["lvl"], m["msg"]
    hint = "generic"
    if re.search(r"login failed|authentication failed", msg, re.I):
        hint = "authentication_failure"
    elif lvl in ("ERROR", "CRITICAL", "FATAL"):
        hint = "service_failure"
    u, ip = _APP_USER.search(msg), _APP_IP.search(msg)
    return {
        "timestamp": ts, "host": None, "process": m["svc"] or "app", "message": msg, "raw": line.strip(),
        "event_hint": hint, "service": m["svc"], "username": u["u"] if u else None,
        "source_ip": ip["ip"] if ip else None, "level": lvl,
    }


def parse_json_record(rec: dict) -> dict | None:
    if not isinstance(rec, dict):
        return None
    ts = _parse_iso(rec.get("timestamp"))
    if ts is None:
        return None
    return {
        "timestamp": ts, "host": rec.get("host"), "process": rec.get("service") or "json",
        "message": str(rec.get("message", "")), "raw": str(rec),
        "event_hint": rec.get("event_type", "generic"), "severity": rec.get("severity"),
        "username": rec.get("username"), "source_ip": rec.get("source_ip"), "service": rec.get("service"),
    }
