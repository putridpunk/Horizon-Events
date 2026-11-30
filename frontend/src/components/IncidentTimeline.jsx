import usePolling from "../services/usePolling.js";
import { getIncidentTimeline } from "../services/api.js";
import { fmtTime } from "../services/constants.js";
import { parseTimestamp } from "../lib/time.js";
import { actionLabel } from "../lib/incidentHistory.js";
import { ErrorBanner, SeverityBadge } from "./common.jsx";

const day = (iso) => parseTimestamp(iso)?.toLocaleDateString(undefined, { day: "numeric", month: "long", year: "numeric" }) ?? "-";
const clock = (iso) => parseTimestamp(iso)?.toLocaleTimeString() ?? "-";

function Entry({ e }) {
  if (e.kind === "alert") {
    return (
      <li className="tl-alert">
        <div><strong>Alert raised</strong> <SeverityBadge value={e.severity} /></div>
        <div>{e.rule_name} <span className="muted mono">{e.alert_id}</span></div>
        <div className="muted">{e.description}</div>
      </li>
    );
  }
  if (e.kind === "history") {
    return (
      <li className="tl-history">
        <div><strong>Analyst</strong></div>
        <div>{e.to_status && e.from_status ? `${e.from_status} → ${e.to_status}` : actionLabel(e.action)}</div>
        {e.detail && <div className="muted">{e.detail}</div>}
      </li>
    );
  }
  return (
    <li className="tl-event">
      <div><span className="mono">{e.event_type}</span> <SeverityBadge value={e.severity} /></div>
      <div>{e.message}</div>
      <div className="muted mono">{[e.source_ip, e.username, e.host].filter(Boolean).join(" · ")}</div>
      <div className="muted">Evidence for <span className="mono">{e.alerts.join(", ")}</span></div>
    </li>
  );
}

/** Everything that happened in an incident in time order: the events behind its alerts, the alerts, and what analysts did. */
export default function IncidentTimeline({ incidentId }) {
  const { data, error } = usePolling(() => getIncidentTimeline(incidentId), [incidentId]);
  if (error) return <ErrorBanner error={error} />;
  if (!data) return <p className="muted">Loading…</p>;
  if (data.entries.length === 0) return <p className="muted">Nothing has happened in this incident yet.</p>;

  const days = [];
  for (const e of data.entries) {
    const label = day(e.at);
    if (!days.length || days[days.length - 1].label !== label) days.push({ label, items: [] });
    days[days.length - 1].items.push(e);
  }
  return (
    <div className="incident-timeline">
      <p className="muted">
        Everything that happened in this incident, oldest first: the events behind its alerts, the alerts, and what analysts did.
      </p>
      {data.truncated && (
        <p className="muted">{`Showing the newest ${data.shown_events} of ${data.event_count} events.`}</p>
      )}
      {days.map((d) => (
        <section key={d.label} aria-label={d.label}>
          <h3>{d.label}</h3>
          <ul className="timeline">
            {d.items.map((e) => (
              <div key={`${e.kind}-${e.id}`} className="tl-row">
                <time className="tl-time muted mono" dateTime={e.at} title={fmtTime(e.at)}>{clock(e.at)}</time>
                <Entry e={e} />
              </div>
            ))}
          </ul>
        </section>
      ))}
    </div>
  );
}
