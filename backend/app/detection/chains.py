"""Built-in attack chains: steps that are routine alone but, in this order and close together, are not. They run on
the sequence engine (sequences.py), so they can be tuned like any rule (window, counts), and the same format is what
a user writes in the rule editor."""
from __future__ import annotations

from app.detection.custom import matches, sequence_event_types, validate_params
from app.detection.rules import Rule
from app.detection.sequences import evaluate_sequence
from app.domain import Severity


def _types(*names: str) -> dict:
    return {"field": "event_type", "op": "eq", "value": names[0]} if len(names) == 1 else \
        {"field": "event_type", "op": "in", "value": list(names)}


class AttackChain(Rule):
    """A rule made of ordered steps. Subclasses only give the steps and the texts."""

    def __init_subclass__(cls, **kwargs):
        super().__init_subclass__(**kwargs)
        cls.event_types = sequence_event_types(cls.default_params["steps"])

    def __init__(self, severity=None, params: dict | None = None):
        super().__init__(severity=severity, params=params)
        self.params = validate_params(self.params)
        self.event_types = sequence_event_types(self.params["steps"])

    def evaluate(self, new_events, history):
        return evaluate_sequence(
            self.id, self.params["steps"], self.params["window_minutes"], self.params["group_by"], new_events,
            history, self.event_types, matches, severity=self.severity, label=self.name, description=self.description)


class BruteForceThenAccess(AttackChain):
    id = "HZ-020"
    name = "Brute force, then access"
    description = ("Many failed sign-ins from one address were followed by a successful one from the same address: "
                   "the password was probably guessed")
    severity = Severity.critical
    default_params = {"window_minutes": 30, "group_by": "source_ip", "steps": [
        {"label": "failed sign-ins", "count": 5, "when": _types("authentication_failure")},
        {"label": "a successful sign-in", "when": _types("authentication_success")}]}


class AccessThenPersistence(AttackChain):
    id = "HZ-021"
    name = "Sign-in, then persistence"
    description = ("An account signed in and soon after installed a service or created a scheduled task, a common way "
                   "to keep access")
    severity = Severity.high
    default_params = {"window_minutes": 15, "group_by": "username", "steps": [
        {"label": "a sign-in", "when": _types("authentication_success", "remote_login")},
        {"label": "a new service or scheduled task", "when": _types("service_installed", "scheduled_task_created")}]}


class PrivilegeThenLogCleared(AttackChain):
    id = "HZ-022"
    name = "Privileged activity, then log cleared"
    description = "Privileged activity on a computer was followed by clearing its audit log, which hides what happened"
    severity = Severity.critical
    default_params = {"window_minutes": 60, "group_by": "host", "steps": [
        {"label": "privileged activity", "when": _types("privilege_escalation", "explicit_credentials")},
        {"label": "the audit log was cleared", "when": _types("log_cleared")}]}


class RemoteLoginThenPowerShell(AttackChain):
    id = "HZ-023"
    name = "Remote login, then suspicious PowerShell"
    description = "A remote sign-in on a computer was followed by a PowerShell script with a pattern attackers use"
    severity = Severity.high
    default_params = {"window_minutes": 30, "group_by": "host", "steps": [
        {"label": "a remote sign-in", "when": _types("remote_login")},
        {"label": "a suspicious PowerShell script", "when": {"all": [
            _types("powershell_script"),
            {"any": [{"field": "raw", "op": "contains", "value": k} for k in
                     ("-encodedcommand", "invoke-expression", "downloadstring", "downloadfile", "iex(", "iex (",
                      "-windowstyle hidden", "-executionpolicy bypass")]}]}}]}


CHAIN_CLASSES = (BruteForceThenAccess, AccessThenPersistence, PrivilegeThenLogCleared, RemoteLoginThenPowerShell)
