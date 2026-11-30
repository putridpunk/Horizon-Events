from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.database.repositories import EventRepository
from app.database.connection import get_session
from app.main import app
from app.detection.chains import (AccessThenPersistence, BruteForceThenAccess, PrivilegeThenLogCleared,
                                  RemoteLoginThenPowerShell)
from app.detection.custom import CustomRule, RuleError, validate_params
from app.detection.registry import build_rule
from app.domain import Event, EventType, Severity
from tests.conftest import make_event

T0 = datetime(2026, 11, 23, 10, 0)
FAIL, OK = EventType.authentication_failure, EventType.authentication_success


def step(*types, count=1, label=""):
    cond = ({"field": "event_type", "op": "eq", "value": types[0].value} if len(types) == 1
            else {"field": "event_type", "op": "in", "value": [t.value for t in types]})
    return {"label": label, "count": count, "when": cond}


def seq_rule(steps, window=30, group_by="source_ip", severity="high"):
    p = validate_params({"steps": steps, "window_minutes": window, "group_by": group_by})
    return CustomRule("CR-100", "Chain", "A chain", severity, p)


def at(minutes, etype=FAIL, ip="9.9.9.9", user="admin", raw=None):
    ts = (T0 + timedelta(minutes=minutes)).isoformat()
    return make_event(etype, ts=ts, ip=ip, user=user, raw=raw or f"{etype.value}|{ts}|{ip}|{user}")


def store(session, *events):
    return EventRepository(session).add_many(list(events))


# ---- validation ------------------------------------------------------------------------------------------------
def test_a_sequence_is_cleaned_and_given_defaults():
    p = validate_params({"steps": [step(FAIL, count="3"), step(OK)]})
    assert p["window_minutes"] == 30 and p["group_by"] == "source_ip"
    assert [s["count"] for s in p["steps"]] == [3, 1]


@pytest.mark.parametrize("bad,message", [
    ({"steps": [step(FAIL)]}, "between 2 and 6 steps"),
    ({"steps": [step(FAIL)] * 7}, "between 2 and 6 steps"),
    ({"steps": [step(FAIL), {"label": "x"}]}, "Step 2 needs conditions"),
    ({"steps": [step(FAIL, count=0), step(OK)]}, "count of step 1"),
    ({"steps": [step(FAIL), step(OK)], "group_by": "service"}, "grouped by one of"),
    ({"steps": [step(FAIL), step(OK)], "window_minutes": 0}, "time window"),
    ({"steps": [step(FAIL), step(OK)], "when": {}}, "not both"),
    ({"steps": [step(FAIL), {"when": {"field": "nope", "op": "eq", "value": "x"}}]}, "Unknown field"),
])
def test_bad_sequences_say_what_is_wrong(bad, message):
    with pytest.raises(RuleError, match=message):
        validate_params(bad)


# ---- the engine ------------------------------------------------------------------------------------------------
def test_steps_in_order_raise_one_detection_with_every_event(session):
    r = seq_rule([step(FAIL, count=3, label="failed sign-ins"), step(OK, label="a sign-in")])
    new = store(session, *[at(i) for i in range(3)], at(5, OK))
    ds = r.evaluate(new, EventRepository(session))
    assert len(ds) == 1
    d = ds[0]
    assert d.source_ip == "9.9.9.9" and d.occurrences == 4 and len(d.events) == 4
    assert "3x failed sign-ins -> a sign-in" in d.description and d.key.startswith("CR-100|source_ip:9.9.9.9|")


def test_the_wrong_order_does_not_match(session):
    r = seq_rule([step(FAIL, count=3), step(OK)])
    new = store(session, at(0, OK), *[at(i) for i in range(1, 4)])
    assert r.evaluate(new, EventRepository(session)) == []


def test_too_few_events_in_a_step_does_not_match(session):
    r = seq_rule([step(FAIL, count=3), step(OK)])
    assert r.evaluate(store(session, at(0), at(1), at(5, OK)), EventRepository(session)) == []


def test_the_whole_chain_must_fit_in_the_window(session):
    r = seq_rule([step(FAIL), step(OK)], window=10)
    assert r.evaluate(store(session, at(0), at(20, OK)), EventRepository(session)) == []
    assert len(r.evaluate(store(session, at(100), at(105, OK)), EventRepository(session))) == 1


def test_other_addresses_do_not_complete_the_chain(session):
    r = seq_rule([step(FAIL, count=2), step(OK)])
    new = store(session, at(0), at(1), at(2, OK, ip="8.8.8.8"))
    assert r.evaluate(new, EventRepository(session)) == []


def test_the_chain_can_finish_with_a_later_batch(session):
    """Earlier steps are already stored; only the last event is new."""
    r = seq_rule([step(FAIL, count=2), step(OK)])
    store(session, at(0), at(1))
    new = store(session, at(4, OK))
    assert len(r.evaluate(new, EventRepository(session))) == 1


def test_a_chain_made_only_of_old_events_is_not_raised_again(session):
    r = seq_rule([step(FAIL), step(OK)])
    store(session, at(0), at(1, OK))
    unrelated = store(session, at(500, EventType.generic, ip="7.7.7.7"))
    assert r.evaluate(unrelated, EventRepository(session)) == []


def test_a_chain_already_raised_is_not_raised_again_by_later_events(session):
    r = seq_rule([step(FAIL), step(OK)])
    repo = EventRepository(session)
    assert len(r.evaluate(store(session, at(0), at(2, OK)), repo)) == 1
    assert r.evaluate(store(session, at(3, OK, raw="again")), repo) == []


def test_groups_by_account(session):
    r = seq_rule([step(FAIL), step(OK)], group_by="username")
    new = store(session, at(0, user="bob", ip="1.1.1.1"), at(1, OK, user="bob", ip="2.2.2.2"))
    ds = r.evaluate(new, EventRepository(session))
    assert len(ds) == 1 and ds[0].username == "bob"


def test_a_stored_sequence_builds_into_a_rule():
    rule = build_rule({"id": "CR-100", "name": "x", "description": "d", "severity": "high",
                       "params": {"steps": [step(FAIL), step(OK)]}})
    assert rule is not None and {t.value for t in rule.event_types} == {"authentication_failure", "authentication_success"}


# ---- the built-in chains ---------------------------------------------------------------------------------------
def test_brute_force_then_access(session):
    rule = BruteForceThenAccess()
    new = store(session, *[at(i) for i in range(5)], at(8, OK))
    ds = rule.evaluate(new, EventRepository(session))
    assert len(ds) == 1 and ds[0].rule_id == "HZ-020" and ds[0].severity is Severity.critical
    assert rule.evaluate(store(session, at(100), at(101), at(105, OK, ip="5.5.5.5")), EventRepository(session)) == []


def test_access_then_persistence(session):
    rule = AccessThenPersistence()
    new = store(session, at(0, OK, user="eve"), at(6, EventType.service_installed, user="eve", ip="1.1.1.1"))
    ds = rule.evaluate(new, EventRepository(session))
    assert len(ds) == 1 and ds[0].rule_id == "HZ-021" and ds[0].username == "eve"


def host_event(etype, minutes, host="WS1", raw=""):
    ts = T0 + timedelta(minutes=minutes)
    return Event(timestamp=ts, source="windows", event_type=etype, severity=Severity.medium, message="m",
                 raw=raw or f"{etype.value}|{ts.isoformat()}|{host}", host=host)


def test_privileged_activity_then_log_cleared(session):
    new = store(session, host_event(EventType.privilege_escalation, 0), host_event(EventType.log_cleared, 20))
    ds = PrivilegeThenLogCleared().evaluate(new, EventRepository(session))
    assert len(ds) == 1 and ds[0].rule_id == "HZ-022"
    other = store(session, host_event(EventType.privilege_escalation, 300), host_event(EventType.log_cleared, 310, host="WS2"))
    assert PrivilegeThenLogCleared().evaluate(other, EventRepository(session)) == []


def test_remote_login_then_suspicious_powershell_only_for_suspicious_scripts(session):
    rule = RemoteLoginThenPowerShell()
    quiet = store(session, host_event(EventType.remote_login, 0), host_event(EventType.powershell_script, 5, raw="Get-Date"))
    assert rule.evaluate(quiet, EventRepository(session)) == []
    bad = store(session, host_event(EventType.remote_login, 100),
                host_event(EventType.powershell_script, 105, raw="powershell -EncodedCommand AAAA"))
    assert len(rule.evaluate(bad, EventRepository(session))) == 1


def test_chains_can_be_tuned():
    rule = BruteForceThenAccess(params={"window_minutes": 5})
    assert rule.params["window_minutes"] == 5 and rule.params["steps"][0]["count"] == 5
    with pytest.raises(RuleError):
        BruteForceThenAccess(params={"window_minutes": 0})


@pytest.fixture
def client(engine):
    def override():
        with Session(engine, expire_on_commit=False) as s:
            yield s
    app.dependency_overrides[get_session] = override
    yield TestClient(app)
    app.dependency_overrides.clear()


def test_a_damaged_chain_setting_is_refused_and_cannot_stop_detection(client):
    client.get("/api/rules")
    bad = client.patch("/api/rules/HZ-020", json={"params": {"window_minutes": 0}})
    assert bad.status_code == 422
    good = client.patch("/api/rules/HZ-020", json={"params": {"window_minutes": 10}})
    assert good.status_code == 200 and good.json()["params"]["window_minutes"] == 10
    assert build_rule({"id": "HZ-020", "severity": "high", "params": {"window_minutes": 0}}) is None


def test_a_sequence_rule_can_be_created_and_tried_through_the_api(client):
    body = {"name": "Chain", "description": "d", "severity": "high",
            "params": {"steps": [step(FAIL, count=2, label="fails"), step(OK, label="in")], "window_minutes": 20}}
    created = client.post("/api/rules/custom", json=body)
    assert created.status_code == 201 and created.json()["params"]["group_by"] == "source_ip"
    tried = client.post("/api/rules/replay", json={"rule_id": created.json()["id"], "days": 7})
    assert tried.status_code == 200 and tried.json()["would_alert"] == 0
    bad = client.post("/api/rules/custom", json={**body, "params": {"steps": [step(FAIL)]}})
    assert bad.status_code == 422
