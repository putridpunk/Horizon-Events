import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import RuleEditor, { fromRule, toParams } from "../components/rules/RuleEditor.jsx";
import * as api from "../services/api.js";

vi.mock("../services/api.js");

const SEQUENCE = {
  id: "CR-007", name: "Chain", description: "Chain", severity: "high", enabled: true, custom: true,
  params: {
    steps: [
      { label: "failed sign-ins", count: 3, when: { all: [{ field: "event_type", op: "eq", value: "authentication_failure" }] } },
      { label: "a sign-in", count: 1, when: { all: [{ field: "event_type", op: "eq", value: "authentication_success" }] } }],
    window_minutes: 20, group_by: "username",
  },
};

describe("sequence rules in the editor", () => {
  it("reads a stored sequence and writes it back unchanged", () => {
    const f = fromRule(SEQUENCE);
    expect(f.kind).toBe("sequence");
    expect(f.steps).toHaveLength(2);
    expect(f.seq_window).toBe(20);
    expect(toParams(f)).toEqual(SEQUENCE.params);
  });

  it("keeps a step's complex conditions as they are", () => {
    const nested = { ...SEQUENCE, params: { ...SEQUENCE.params, steps: [
      { label: "x", count: 1, when: { any: [{ field: "username", op: "eq", value: "a" }, { field: "username", op: "eq", value: "b" }] } },
      SEQUENCE.params.steps[1]] } };
    const f = fromRule(nested);
    expect(f.steps[0].nested).toBeTruthy();
    expect(toParams(f).steps[0].when).toEqual(nested.params.steps[0].when);
  });

  it("starts a new rule as one kind of event", () => {
    expect(fromRule(null).kind).toBe("one");
    expect(toParams(fromRule(null))).toHaveProperty("when");
  });

  it("builds a sequence from the form and sends it", async () => {
    api.createCustomRule.mockResolvedValue({});
    const onSaved = vi.fn();
    render(<RuleEditor rule={null} onSaved={onSaved} onClose={() => {}} />);
    await userEvent.type(screen.getByLabelText("Name"), "My chain");
    await userEvent.selectOptions(screen.getByLabelText("Kind of rule"), "sequence");
    expect(screen.getByText("Step 1")).toBeInTheDocument();
    expect(screen.getByText("Step 2")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Step 1 name"), "failures");
    const count = screen.getByLabelText("Step 1 count");
    await userEvent.clear(count);
    await userEvent.type(count, "4");
    await userEvent.click(screen.getByRole("button", { name: "Add a step" }));
    expect(within(screen.getByRole("group", { name: "Step 3" })).getByLabelText("Step 3 condition 1 field")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Create rule" }));
    const body = api.createCustomRule.mock.calls[0][0];
    expect(body.params.steps).toHaveLength(3);
    expect(body.params.steps[0]).toMatchObject({ label: "failures", count: 4 });
    expect(body.params).toMatchObject({ window_minutes: 30, group_by: "source_ip" });
    expect(body.params).not.toHaveProperty("when");
    expect(onSaved).toHaveBeenCalled();
  });

  it("does not let a sequence drop below two steps", async () => {
    render(<RuleEditor rule={SEQUENCE} onSaved={() => {}} onClose={() => {}} />);
    expect(screen.getByLabelText("Remove step 1")).toBeDisabled();
    await userEvent.click(screen.getByRole("button", { name: "Add a step" }));
    expect(screen.getByLabelText("Remove step 1")).toBeEnabled();
  });
});
