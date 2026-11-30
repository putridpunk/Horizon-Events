import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import ImportButton from "../components/ImportButton.jsx";
import * as api from "../services/api.js";

vi.mock("../services/api.js");

const withFile = (file) => ({ dataTransfer: { types: ["Files"], files: [file] } });
const file = () => new File(["Nov 23 14:20:31 web01 sshd[9]: Failed password"], "auth.log", { type: "text/plain" });

describe("import by drop and automatic type", () => {
  it("detects the type by default and says what it found", async () => {
    api.importLogs.mockResolvedValue({ imported: 7, skipped: 0, duplicates: 0, alerts_created: 4, source_type: "linux_auth" });
    render(<ImportButton />);
    expect(screen.getByLabelText("Log source type")).toHaveValue("auto");
    await userEvent.upload(screen.getByTestId("import-file"), file());
    expect(api.importLogs).toHaveBeenCalledWith(expect.any(File), "auto");
    expect(await screen.findByText("7 imported, 0 skipped, 0 duplicates, 4 new alerts")).toBeInTheDocument();
    expect(screen.getByText("Linux auth log", { selector: "strong" })).toBeInTheDocument();
  });

  it("does not claim a detection when the type was chosen by hand", async () => {
    api.importLogs.mockResolvedValue({ imported: 1, skipped: 0, duplicates: 0, alerts_created: 0, source_type: "windows" });
    render(<ImportButton />);
    await userEvent.selectOptions(screen.getByLabelText("Log source type"), "windows");
    await userEvent.upload(screen.getByTestId("import-file"), file());
    await screen.findByText(/1 imported/);
    expect(screen.queryByText(/Detected as/)).not.toBeInTheDocument();
  });

  it("shows a drop hint while a file is dragged over the window, and imports the file dropped", async () => {
    api.importLogs.mockResolvedValue({ imported: 2, skipped: 0, duplicates: 0, alerts_created: 1, source_type: "linux_auth" });
    render(<ImportButton />);
    expect(screen.queryByText("Drop a log file to import it")).not.toBeInTheDocument();
    const f = file();
    act(() => { fireEvent.dragEnter(window, withFile(f)); });
    expect(await screen.findByText("Drop a log file to import it")).toBeInTheDocument();
    act(() => { fireEvent.drop(window, withFile(f)); });
    await waitFor(() => expect(api.importLogs).toHaveBeenCalledWith(f, "auto"));
    await waitFor(() => expect(screen.queryByText("Drop a log file to import it")).not.toBeInTheDocument());
    expect(await screen.findByText("2 imported, 0 skipped, 0 duplicates, 1 new alerts")).toBeInTheDocument();
  });

  it("ignores drags that carry no files (selected text, for example)", () => {
    render(<ImportButton />);
    act(() => { fireEvent.dragEnter(window, { dataTransfer: { types: ["text/plain"], files: [] } }); });
    expect(screen.queryByText("Drop a log file to import it")).not.toBeInTheDocument();
  });

  it("hides the hint when the drag leaves the window", async () => {
    render(<ImportButton />);
    act(() => { fireEvent.dragEnter(window, withFile(file())); });
    expect(await screen.findByText("Drop a log file to import it")).toBeInTheDocument();
    act(() => { fireEvent.dragLeave(window, withFile(file())); });
    await waitFor(() => expect(screen.queryByText("Drop a log file to import it")).not.toBeInTheDocument());
  });

  it("shows the error when the server refuses the file", async () => {
    api.importLogs.mockRejectedValue(new Error("Windows event log files (.evtx) can only be read on Windows."));
    render(<ImportButton />);
    act(() => { fireEvent.drop(window, withFile(file())); });
    expect(await screen.findByText(/can only be read on Windows/)).toBeInTheDocument();
  });
});
