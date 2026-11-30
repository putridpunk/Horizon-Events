import { useState } from "react";
import { createCustomRule, replaceCustomRule, replayRule } from "../../services/api.js";
import { SEVERITIES } from "../../services/constants.js";
import ReplayResult from "./ReplayResult.jsx";

import ConditionRows, { fromNode, isPlain, toNode } from "./ConditionRows.jsx";

export { FIELDS, OPS } from "./ConditionRows.jsx";
const DAYS = [1, 7, 30, 90];
const BLANK_STEP = () => ({ label: "", count: 1, conditions: [{ field: "event_type", op: "eq", value: "authentication_failure" }], nested: null });
const BLANK = {
  kind: "one", name: "", description: "", severity: "medium", match: "all", threshold: 1, window_minutes: 10, group_by: "none",
  conditions: [{ field: "event_type", op: "eq", value: "authentication_failure" }], nested: null,
  steps: [BLANK_STEP(), { ...BLANK_STEP(), conditions: [{ field: "event_type", op: "eq", value: "authentication_success" }] }],
  seq_window: 30, seq_group: "source_ip",
};

function fromStep(step) {
  const when = step.when ?? {};
  const list = when.all ?? (when.field ? [when] : null);
  const base = { label: step.label ?? "", count: step.count ?? 1 };
  return list && list.every(isPlain)
    ? { ...base, conditions: list.map(fromNode), nested: null }
    : { ...base, conditions: [], nested: when };
}

/** The editor handles one flat list of conditions; anything more complex (for example from a Sigma rule) is kept as is. */
export function fromRule(rule) {
  const fresh = () => ({ ...BLANK, conditions: BLANK.conditions.map((c) => ({ ...c })), steps: [BLANK_STEP(), { ...BLANK_STEP(), conditions: [{ field: "event_type", op: "eq", value: "authentication_success" }] }] });
  if (!rule) return fresh();
  const p = rule.params ?? {};
  const named = { name: rule.name, description: rule.description === rule.name ? "" : rule.description, severity: rule.severity };
  if (Array.isArray(p.steps)) {
    return { ...fresh(), ...named, kind: "sequence", steps: p.steps.map(fromStep), seq_window: p.window_minutes ?? 30, seq_group: p.group_by ?? "source_ip" };
  }
  const when = p.when ?? {};
  const base = { ...fresh(), ...named, threshold: p.threshold ?? 1, window_minutes: p.window_minutes ?? 10, group_by: p.group_by ?? "none" };
  const list = when.all ?? when.any ?? (when.field ? [when] : null);
  if (list && list.every(isPlain)) {
    return { ...base, match: when.any ? "any" : "all", conditions: list.map(fromNode) };
  }
  return { ...base, match: "all", conditions: [], nested: when };
}

export function toParams(f) {
  if (f.kind === "sequence") {
    return {
      steps: f.steps.map((s) => ({ label: s.label, count: Number(s.count), when: s.nested ?? { all: s.conditions.map(toNode) } })),
      window_minutes: Number(f.seq_window), group_by: f.seq_group,
    };
  }
  const when = f.nested ?? { [f.match]: f.conditions.map(toNode) };
  return { when, threshold: Number(f.threshold), window_minutes: Number(f.window_minutes), group_by: f.group_by };
}

/** Write or change a rule of your own, and try it on the past before it raises a single alert. */
export default function RuleEditor({ rule, onSaved, onClose }) {
  const [f, setF] = useState(() => fromRule(rule));
  const [days, setDays] = useState(7);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [result, setResult] = useState(null);

  const set = (key) => (e) => setF((s) => ({ ...s, [key]: e.target.value }));
  const setConds = (conditions) => setF((s) => ({ ...s, conditions }));
  const setStep = (i, patch) => setF((s) => ({ ...s, steps: s.steps.map((x, j) => (j === i ? { ...x, ...patch } : x)) }));
  const addStep = () => setF((s) => ({ ...s, steps: [...s.steps, BLANK_STEP()] }));
  const removeStep = (i) => setF((s) => ({ ...s, steps: s.steps.filter((_, j) => j !== i) }));
  const single = {
    row: (n) => `Condition ${n}`, field: (n) => `Condition ${n} field`, test: (n) => `Condition ${n} test`,
    value: (n) => `Condition ${n} value`, remove: (n) => `Remove condition ${n}`,
  };
  const stepNames = (k) => ({
    row: (n) => `Step ${k} condition ${n}`, field: (n) => `Step ${k} condition ${n} field`, test: (n) => `Step ${k} condition ${n} test`,
    value: (n) => `Step ${k} condition ${n} value`, remove: (n) => `Remove step ${k} condition ${n}`,
  });

  async function run(action) {
    setBusy(true);
    setError(null);
    try {
      await action();
    } catch (e) {
      setError(e.message || String(e));
    } finally {
      setBusy(false);
    }
  }

  const test = () => run(async () => {
    setResult(await replayRule({ name: f.name || "Draft rule", severity: f.severity, params: toParams(f), days }));
  });
  const save = (e) => {
    e.preventDefault();
    return run(async () => {
      const body = { name: f.name, description: f.description, severity: f.severity, params: toParams(f), enabled: rule?.enabled ?? true };
      await (rule ? replaceCustomRule(rule.id, body) : createCustomRule(body));
      onSaved();
    });
  };

  return (
    <form className="settings-form" onSubmit={save} aria-label="Rule editor">
      <label>Name<input required maxLength={100} value={f.name} onChange={set("name")} /></label>
      <label>What it means (shown on its alerts)
        <input maxLength={1000} value={f.description} onChange={set("description")} />
      </label>
      <label>Severity
        <select value={f.severity} onChange={set("severity")}>{SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}</select>
      </label>

      <label>What it looks for
        <select value={f.kind} onChange={set("kind")} aria-label="Kind of rule">
          <option value="one">One kind of event</option>
          <option value="sequence">A sequence of steps</option>
        </select>
      </label>

      {f.kind === "one" ? (
        <>
          <fieldset>
            <legend>When an event matches</legend>
            {f.nested ? (
              <p className="muted">
                This rule's conditions are more complex than this editor shows (for example, imported from a Sigma rule). They are
                kept as they are; you can still change the name, severity and counts.
              </p>
            ) : (
              <>
                <label>
                  <select value={f.match} onChange={set("match")} aria-label="Match mode">
                    <option value="all">all of these</option><option value="any">any of these</option>
                  </select>
                </label>
                <ConditionRows conditions={f.conditions} onChange={setConds} names={single} />
              </>
            )}
          </fieldset>

          <fieldset>
            <legend>Raise an alert</legend>
            <div className="toolbar">
              <label>after at least
                <input type="number" min="1" max="10000" value={f.threshold} onChange={set("threshold")} style={{ width: 90 }} />
              </label>
              <span>matching events</span>
              {Number(f.threshold) > 1 && (
                <label>within
                  <input type="number" min="1" max="10080" value={f.window_minutes} onChange={set("window_minutes")} style={{ width: 90 }} />
                </label>
              )}
              {Number(f.threshold) > 1 && <span>minutes</span>}
            </div>
            <label>Count separately for each
              <select value={f.group_by} onChange={set("group_by")}>
                <option value="none">(everything together)</option>
                {["source_ip", "username", "host", "service"].map((g) => <option key={g} value={g}>{g}</option>)}
              </select>
            </label>
          </fieldset>
        </>
      ) : (
        <>
          <p className="muted">
            An alert is raised when these steps happen in this order, for the same address, account or computer, close together.
            A step can need several matching events before the next one counts.
          </p>
          {f.steps.map((st, i) => (
            <fieldset key={i} aria-label={`Step ${i + 1}`}>
              <legend>{`Step ${i + 1}`}</legend>
              <div className="toolbar">
                <label>Name of the step
                  <input maxLength={80} value={st.label} onChange={(e) => setStep(i, { label: e.target.value })}
                    aria-label={`Step ${i + 1} name`} placeholder="for example: failed sign-ins" style={{ width: 340, maxWidth: "100%" }} />
                </label>
                <label>needs at least
                  <input type="number" min="1" max="1000" value={st.count} style={{ width: 90 }}
                    onChange={(e) => setStep(i, { count: e.target.value })} aria-label={`Step ${i + 1} count`} />
                </label>
                <span>matching events</span>
                <button type="button" onClick={() => removeStep(i)} disabled={f.steps.length <= 2}
                  aria-label={`Remove step ${i + 1}`}>Remove</button>
              </div>
              {st.nested ? (
                <p className="muted">This step's conditions are more complex than this editor shows. They are kept as they are.</p>
              ) : (
                <ConditionRows conditions={st.conditions} onChange={(conditions) => setStep(i, { conditions })} names={stepNames(i + 1)} />
              )}
            </fieldset>
          ))}
          <button type="button" onClick={addStep} disabled={f.steps.length >= 6}>Add a step</button>
          <fieldset>
            <legend>Raise an alert</legend>
            <div className="toolbar">
              <label>when all steps happen within
                <input type="number" min="1" max="10080" value={f.seq_window} onChange={set("seq_window")} style={{ width: 90 }} />
              </label>
              <span>minutes</span>
            </div>
            <label>Follow the steps separately for each
              <select value={f.seq_group} onChange={set("seq_group")}>
                {["source_ip", "username", "host"].map((g) => <option key={g} value={g}>{g}</option>)}
              </select>
            </label>
          </fieldset>
        </>
      )}

      <fieldset>
        <legend>Try it on the past</legend>
        <div className="toolbar">
          <label>Look back
            <select value={days} onChange={(e) => setDays(Number(e.target.value))}>
              {DAYS.map((d) => <option key={d} value={d}>{`${d} ${d === 1 ? "day" : "days"}`}</option>)}
            </select>
          </label>
          <button type="button" disabled={busy} onClick={test}>Test this rule</button>
        </div>
        <p className="muted">Shows what it would have flagged. Nothing is saved and no notification is sent.</p>
        {result && <ReplayResult result={result} />}
      </fieldset>

      {error && <div className="error" role="alert">{error}</div>}
      <div className="actions">
        <button type="submit" className="primary" disabled={busy}>{rule ? "Save changes" : "Create rule"}</button>
        <button type="button" disabled={busy} onClick={onClose}>Cancel</button>
      </div>
    </form>
  );
}
