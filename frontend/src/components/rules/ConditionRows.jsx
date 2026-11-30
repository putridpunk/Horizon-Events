import { EVENT_TYPES } from "../../services/constants.js";

export const FIELDS = ["event_type", "severity", "username", "source_ip", "host", "service", "source", "message", "raw"];
export const OPS = [
  ["eq", "is"], ["ne", "is not"], ["contains", "contains"], ["not_contains", "does not contain"],
  ["startswith", "starts with"], ["endswith", "ends with"], ["in", "is one of (comma separated)"],
  ["glob", "matches pattern (* = anything)"], ["cidr", "is in address block"], ["severity_gte", "is at least"],
  ["severity_lte", "is at most"], ["present", "is present"], ["absent", "is missing"],
];
export const NO_VALUE = ["present", "absent"];

export const isPlain = (c) => c && typeof c.field === "string" && c.op !== "raw_field" && c.name === undefined;

export const toNode = (c) => (NO_VALUE.includes(c.op) ? { field: c.field, op: c.op } : { field: c.field, op: c.op, value: c.value });
export const fromNode = (c) => ({ field: c.field, op: c.op, value: Array.isArray(c.value) ? c.value.join(", ") : c.value ?? "" });

/** A list of "field, test, value" rows with add and remove. `names` says how each row is called for assistive technology. */
export default function ConditionRows({ conditions, onChange, names }) {
  const change = (i, key) => (e) => onChange(conditions.map((c, j) => (j === i ? { ...c, [key]: e.target.value } : c)));
  const remove = (i) => onChange(conditions.filter((_, j) => j !== i));
  const add = () => onChange([...conditions, { field: "username", op: "eq", value: "" }]);
  return (
    <>
      {conditions.map((c, i) => (
        <div className="toolbar" key={i} role="group" aria-label={names.row(i + 1)}>
          <select value={c.field} onChange={change(i, "field")} aria-label={names.field(i + 1)}>
            {FIELDS.map((x) => <option key={x} value={x}>{x}</option>)}
          </select>
          <select value={c.op} onChange={change(i, "op")} aria-label={names.test(i + 1)}>
            {OPS.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
          </select>
          {!NO_VALUE.includes(c.op) && (
            <input value={c.value} onChange={change(i, "value")} aria-label={names.value(i + 1)}
              list={c.field === "event_type" ? "rule-event-types" : undefined} />
          )}
          <button type="button" onClick={() => remove(i)} disabled={conditions.length === 1}
            aria-label={names.remove(i + 1)}>Remove</button>
        </div>
      ))}
      <datalist id="rule-event-types">{EVENT_TYPES.map((t) => <option key={t} value={t} />)}</datalist>
      <button type="button" onClick={add}>Add a condition</button>
    </>
  );
}
