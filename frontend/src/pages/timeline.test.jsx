import { render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import IncidentTimeline from "../components/IncidentTimeline.jsx";
import { mockApiDefaults } from "../test/mockApi.js";
import * as api from "../services/api.js";

vi.mock("../services/api.js");

const TIMELINE = {
  incident_id: "INC-000001", event_count: 3, shown_events: 3, truncated: false,
  entries: [
    { kind: "event", at: "2026-11-23T03:10:10", id: 1, event_type: "authentication_failure", severity: "medium",
      message: "Failed password for admin", source_ip: "198.51.100.7", username: "admin", host: null, alerts: ["ALT-000001"] },
    { kind: "event", at: "2026-11-23T03:12:05", id: 2, event_type: "authentication_success", severity: "low",
      message: "Accepted password for admin", source_ip: "198.51.100.7", username: "admin", host: "web01", alerts: ["ALT-000001", "ALT-000004"] },
    { kind: "alert", at: "2026-11-23T03:12:05", id: 4, alert_id: "ALT-000004", rule_id: "HZ-020", rule_name: "Brute force, then access",
      severity: "critical", description: "A chain.", source_ip: "198.51.100.7", username: "admin", occurrences: 6, detected_at: "2026-11-23T03:12:06" },
    { kind: "history", at: "2026-11-24T09:00:00", id: 7, action: "status_changed", detail: "Looking into it", from_status: "OPEN", to_status: "INVESTIGATING" },
  ],
};

describe("incident timeline", () => {
  it("lists events, alerts and analyst actions by day, saying what each event is evidence for", async () => {
    mockApiDefaults();
    vi.mocked(api.getIncidentTimeline).mockResolvedValue(TIMELINE);
    render(<IncidentTimeline incidentId={1} />);
    expect(await screen.findByText("Failed password for admin")).toBeInTheDocument();
    expect(api.getIncidentTimeline).toHaveBeenCalledWith(1);
    expect(screen.getByText("Alert raised")).toBeInTheDocument();
    expect(screen.getByText("Brute force, then access")).toBeInTheDocument();
    expect(screen.getByText("ALT-000001, ALT-000004")).toBeInTheDocument();
    expect(screen.getByText("OPEN → INVESTIGATING")).toBeInTheDocument();
    expect(screen.getByText("Looking into it")).toBeInTheDocument();
    expect(screen.getAllByRole("region")).toHaveLength(2); // two different days
    const first = screen.getAllByRole("region")[0];
    expect(within(first).getByText("Accepted password for admin")).toBeInTheDocument();
  });

  it("says when only the newest events are shown", async () => {
    mockApiDefaults();
    vi.mocked(api.getIncidentTimeline).mockResolvedValue({ ...TIMELINE, truncated: true, shown_events: 2, event_count: 900 });
    render(<IncidentTimeline incidentId={1} />);
    expect(await screen.findByText("Showing the newest 2 of 900 events.")).toBeInTheDocument();
  });

  it("says so when nothing has happened", async () => {
    mockApiDefaults();
    render(<IncidentTimeline incidentId={1} />);
    expect(await screen.findByText("Nothing has happened in this incident yet.")).toBeInTheDocument();
  });

  it("shows a banner when the timeline cannot be loaded", async () => {
    mockApiDefaults();
    vi.mocked(api.getIncidentTimeline).mockRejectedValue(new Error("Request failed (500)"));
    render(<IncidentTimeline incidentId={1} />);
    expect(await screen.findByText(/Request failed \(500\)/)).toBeInTheDocument();
  });
});
