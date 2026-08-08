import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { MockGuardianClient } from "./guardian/mock";
import { GuardianClientError, type GuardianClient } from "./guardian/types";

const FIXED_NOW = new Date("2026-03-04T13:56:30Z").getTime();

let client: MockGuardianClient;

function makeClient() {
  return new MockGuardianClient({ now: () => Date.now(), stepIntervalMs: 900 });
}

function renderApp(override?: GuardianClient) {
  return render(<App client={override ?? client} />);
}

/** Every method rejects, standing in for an unreachable Guardian socket. */
function unreachableClient(): GuardianClient {
  const fail = () => Promise.reject(new GuardianClientError("socket_unavailable", "socket is closed"));
  return {
    getStatus: fail,
    getDiagnostics: fail,
    getRuns: fail,
    getSecurityStatus: fail,
    getMonitoringPolicy: fail,
    updateMonitoringPolicy: fail,
    startScan: fail,
    cancelRun: fail,
    createCleanupPreview: fail,
    getCleanupPreview: fail,
  } as unknown as GuardianClient;
}

async function goTo(label: string) {
  fireEvent.click(screen.getByRole("button", { name: label }));
}

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  vi.setSystemTime(FIXED_NOW);
  client = makeClient();
});

afterEach(() => {
  client.dispose();
  cleanup();
  vi.useRealTimers();
});

describe("navigation and read-only guarantees", () => {
  it("navigates between the four views", async () => {
    renderApp();
    expect(await screen.findByRole("heading", { name: "Space is critically low" })).toBeTruthy();

    await goTo("Space sources");
    expect(await screen.findByRole("heading", { name: "Where the sample grew" })).toBeTruthy();

    await goTo("Run journal");
    expect(await screen.findByRole("heading", { name: "Authorizations and runs" })).toBeTruthy();

    await goTo("Settings");
    expect(await screen.findByRole("heading", { name: "Quiet until it matters" })).toBeTruthy();
  });

  it("offers no control that removes anything, only preview and proposal", async () => {
    renderApp();
    // Cleanup affordances legitimately exist now; none of them may act.
    const forbidden = /delete|empty trash|clean now|free up/i;

    for (const view of ["Overview", "Space sources", "Run journal", "Settings"]) {
      await goTo(view);
      await act(async () => {
        await Promise.resolve();
      });
      const controls = [
        ...screen.queryAllByRole("button"),
        ...screen.queryAllByRole("link"),
        ...screen.queryAllByRole("checkbox"),
      ];
      for (const control of controls) {
        expect(control.textContent ?? "").not.toMatch(forbidden);
      }
    }

    await goTo("Space sources");
    expect(await screen.findByText("Nothing here deletes anything")).toBeTruthy();

    // The furthest a selection can go inside this app is a proposal.
    fireEvent.click(await selectionCheckbox("Library/Caches"));
    fireEvent.click(screen.getByRole("button", { name: "Prepare cleanup preview" }));
    const panel = await screen.findByRole("region", { name: "Cleanup preview" });
    expect(within(panel).getByRole("button").textContent).toBe("Request cleanup approval");
  });

  it("hands off to Personal Contracts without granting any cleanup authority", async () => {
    renderApp();
    fireEvent.click(await screen.findByRole("button", { name: "Request another scan" }));
    const dialog = screen.getByRole("dialog", { name: "Request a bounded scan" });
    expect(within(dialog).getByText("Unavailable")).toBeTruthy();
    const open = within(dialog).getByRole("button", { name: "Open Personal Contracts" });
    expect(open.hasAttribute("disabled")).toBe(false);

    const maxFiles = within(dialog).getByLabelText("Maximum files") as HTMLInputElement;
    expect(maxFiles.value).toBe("5000");
    fireEvent.change(maxFiles, { target: { value: "999999" } });
    expect(within(dialog).getByText(/Enter a whole number between/)).toBeTruthy();
    expect(open.hasAttribute("disabled")).toBe(true);
    fireEvent.change(maxFiles, { target: { value: "8000" } });
    expect(open.hasAttribute("disabled")).toBe(false);

    const opened = vi.spyOn(window, "open").mockReturnValue({} as Window);
    fireEvent.click(open);
    await vi.waitFor(() => {
      expect(opened).toHaveBeenCalledWith(
        "http://localhost:8080/contracts",
        "_blank",
        "noopener,noreferrer",
      );
    });
    opened.mockRestore();
  });
});

describe("overview evidence", () => {
  it("states bytes, share, reasons and that nothing was changed", async () => {
    renderApp();
    expect(await screen.findByText(/6\.4 GB available of 494\.4 GB/)).toBeTruthy();
    expect(screen.getByText(/available bytes below critical threshold/)).toBeTruthy();
    expect(screen.getByText(/Disk Guardian did not modify, move, or delete anything/)).toBeTruthy();
  });

  it("marks the sample as stale when it is older than ten minutes", async () => {
    vi.setSystemTime(FIXED_NOW + 30 * 60 * 1000);
    renderApp();
    expect(await screen.findByText("This sample is stale.")).toBeTruthy();
  });
});

describe("scan journal", () => {
  it("offers Start scan only for an imported, unexpired authorization", async () => {
    renderApp();
    await goTo("Run journal");
    const starts = await screen.findAllByRole("button", { name: "Start scan" });
    expect(starts).toHaveLength(1);

    const row = starts[0].closest("li") as HTMLElement;
    expect(within(row).getByText("Imported")).toBeTruthy();
    expect(within(row).getByText("authorization-91af02be")).toBeTruthy();
    expect(screen.getByText("Expired")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Cancel scan" })).toBeNull();
  });

  it("polls after Start until a terminal 100% state remains visible", async () => {
    renderApp();
    await goTo("Run journal");
    fireEvent.click(await screen.findByRole("button", { name: "Start scan" }));

    await waitFor(() => expect(screen.getByText("Running")).toBeTruthy());
    const meter = screen
      .getAllByRole("progressbar")
      .find((node) => node.getAttribute("aria-label")?.includes("authorization-91af02be"))!;
    expect(Number(meter.getAttribute("aria-valuenow"))).toBe(0);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(2000);
    });
    const mid = screen
      .getAllByRole("progressbar")
      .find((node) => node.getAttribute("aria-label")?.includes("authorization-91af02be"))!;
    expect(Number(mid.getAttribute("aria-valuenow"))).toBeGreaterThanOrEqual(25);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(6000);
    });
    await waitFor(() => {
      const final = screen
        .getAllByRole("progressbar")
        .find((node) => node.getAttribute("aria-label")?.includes("authorization-91af02be"))!;
      expect(final.getAttribute("aria-valuenow")).toBe("100");
    });

    const finishedRow = screen
      .getAllByRole("progressbar")
      .find((node) => node.getAttribute("aria-label")?.includes("authorization-91af02be"))!
      .closest("li") as HTMLElement;
    expect(within(finishedRow).getByText("Succeeded")).toBeTruthy();
    expect(within(finishedRow).queryByRole("button", { name: "Start scan" })).toBeNull();
    expect(within(finishedRow).queryByRole("button", { name: "Cancel scan" })).toBeNull();

    // Polling stopped: no further state churn once terminal.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(screen.queryByText("Running")).toBeNull();
  });

  it("shows Cancel scan only while a run is running", async () => {
    renderApp();
    await goTo("Run journal");
    fireEvent.click(await screen.findByRole("button", { name: "Start scan" }));

    const cancel = await screen.findByRole("button", { name: "Cancel scan" });
    expect(screen.queryByRole("button", { name: "Start scan" })).toBeNull();

    fireEvent.click(cancel);
    await waitFor(() => expect(screen.getByText("Cancelled")).toBeTruthy());
    expect(screen.queryByRole("button", { name: "Cancel scan" })).toBeNull();
  });

  it("suppresses duplicate start clicks while the action is pending", async () => {
    const startScan = vi.spyOn(client, "startScan");
    renderApp();
    await goTo("Run journal");
    const start = await screen.findByRole("button", { name: "Start scan" });
    fireEvent.click(start);
    fireEvent.click(start);
    await waitFor(() => expect(screen.getByText("Running")).toBeTruthy());
    expect(startScan).toHaveBeenCalledTimes(1);
  });
});

describe("settings", () => {
  it("saves thresholds with the snapshot revision and keeps exact bytes", async () => {
    renderApp();
    await goTo("Settings");
    const warning = (await screen.findByLabelText("Warning size")) as HTMLInputElement;
    expect(warning.value).toBe("50");

    fireEvent.change(warning, { target: { value: "60.5" } });
    fireEvent.click(screen.getByRole("button", { name: "Save thresholds" }));

    await waitFor(() => expect(screen.getByText(/Policy revision 4/)).toBeTruthy());
    const saved = await client.getMonitoringPolicy();
    expect(saved.policy.warningBytes).toBe("60500000000");
  });

  it("rejects a critical size above the warning size", async () => {
    renderApp();
    await goTo("Settings");
    fireEvent.change(await screen.findByLabelText("Critical size"), { target: { value: "900" } });
    fireEvent.click(screen.getByRole("button", { name: "Save thresholds" }));
    expect(await screen.findByText("The critical size must not exceed the warning size.")).toBeTruthy();
  });

  it("reloads and explains when the policy changed elsewhere", async () => {
    const conflicting: GuardianClient = {
      ...client,
      getStatus: () => client.getStatus(),
      getDiagnostics: () => client.getDiagnostics(),
      getRuns: () => client.getRuns(),
      getSecurityStatus: () => client.getSecurityStatus(),
      getMonitoringPolicy: vi
        .fn()
        .mockResolvedValueOnce({
          schemaVersion: 1,
          revision: 3,
          policy: {
            warningBytes: "50000000000",
            criticalBytes: "20000000000",
            warningBasisPoints: 1000,
            criticalBasisPoints: 400,
          },
        })
        .mockResolvedValue({
          schemaVersion: 1,
          revision: 9,
          policy: {
            warningBytes: "70000000000",
            criticalBytes: "25000000000",
            warningBasisPoints: 1200,
            criticalBasisPoints: 500,
          },
        }),
      updateMonitoringPolicy: vi
        .fn()
        .mockRejectedValue(new GuardianClientError("revision_conflict", "stale revision")),
      startScan: (id: string) => client.startScan(id),
      cancelRun: (id: string) => client.cancelRun(id),
      createCleanupPreview: (entries) => client.createCleanupPreview(entries),
      getCleanupPreview: (ref: string) => client.getCleanupPreview(ref),
    };

    renderApp(conflicting);
    await goTo("Settings");
    fireEvent.change(await screen.findByLabelText("Warning size"), { target: { value: "55" } });
    fireEvent.click(screen.getByRole("button", { name: "Save thresholds" }));

    expect(await screen.findByText(/changed elsewhere/)).toBeTruthy();
    expect((screen.getByLabelText("Warning size") as HTMLInputElement).value).toBe("70");
    expect(screen.getAllByText(/revision 9/).length).toBeGreaterThan(0);
  });
});

describe("degraded service", () => {
  it("renders a truthful degraded state in every view instead of data", async () => {
    renderApp(unreachableClient());

    expect(await screen.findByRole("heading", { name: "Status is unavailable" })).toBeTruthy();
    expect(screen.getAllByText("socket_unavailable").length).toBeGreaterThan(0);
    expect(screen.queryByText(/available of/)).toBeNull();

    await goTo("Space sources");
    expect(await screen.findByRole("heading", { name: "Evidence is unavailable" })).toBeTruthy();

    await goTo("Run journal");
    expect(await screen.findByText("The run journal is unavailable.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Start scan" })).toBeNull();

    await goTo("Settings");
    expect(await screen.findByText("Monitoring policy is unavailable.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Save thresholds" })).toBeNull();
  });
});

async function selectionCheckbox(relativePath: string) {
  return screen.findByRole("checkbox", {
    name: `Include ~/${relativePath} in a cleanup preview`,
  });
}

describe("cleanup selection and preview", () => {
  it("sums the selection and offers no checkbox outside the cleanup roots", async () => {
    renderApp();
    await goTo("Space sources");

    expect(await screen.findByText("Outside cleanup roots")).toBeTruthy();
    expect(screen.getAllByRole("checkbox")).toHaveLength(3);

    fireEvent.click(await selectionCheckbox("Developer/Xcode/DerivedData"));
    expect(screen.getByText(/1 item · 411\.8 MB selected/)).toBeTruthy();

    fireEvent.click(await selectionCheckbox("Library/Caches"));
    expect(screen.getByText(/2 items · 599\.2 MB selected/)).toBeTruthy();

    fireEvent.click(await selectionCheckbox("Library/Caches"));
    expect(screen.getByText(/1 item · 411\.8 MB selected/)).toBeTruthy();
  });

  it("shows the exact entries, the preview identity and the not-approval statement", async () => {
    renderApp();
    await goTo("Space sources");
    fireEvent.click(await selectionCheckbox("Developer/Xcode/DerivedData"));
    fireEvent.click(await selectionCheckbox("Library/Caches"));
    fireEvent.click(screen.getByRole("button", { name: "Prepare cleanup preview" }));

    const panel = await screen.findByRole("region", { name: "Cleanup preview" });
    const rows = within(panel).getAllByRole("row");
    // Canonical order (spec §4.4): scopeId, then relative path.
    expect(rows[1].textContent).toContain("~/Library/Caches");
    expect(rows[2].textContent).toContain("~/Developer/Xcode/DerivedData");
    expect(within(panel).getAllByText("scan estimate")).toHaveLength(2);
    expect(within(panel).getByText(/599\.2 MB/)).toBeTruthy();
    expect(within(panel).getByText("Diagnostic evidence is not cleanup approval.")).toBeTruthy();
    expect(
      within(panel).getByText(/revalidated immediately before it is moved/),
    ).toBeTruthy();
    expect(within(panel).getByText(/put back in Finder/)).toBeTruthy();
    expect(within(panel).getByText(/partial, not failed/)).toBeTruthy();

    const summary = await client.createCleanupPreview([
      { scope: "user.developer-builds", relativePath: "Developer/Xcode/DerivedData" },
      { scope: "user.caches", relativePath: "Library/Caches" },
    ]);
    expect(within(panel).getByText(summary.previewRef)).toBeTruthy();

    fireEvent.click(within(panel).getByRole("button", { name: "Request cleanup approval" }));
    const dialog = await screen.findByRole("dialog", { name: "Request cleanup approval" });
    expect(within(dialog).getByText("guardian.cleanup.trash v1")).toBeTruthy();
    expect(within(dialog).getByText("Move to Trash, reversible in Finder")).toBeTruthy();
    expect(within(dialog).getByText(summary.previewRef)).toBeTruthy();
    // maxEntries is the selection count; maxBytes the estimate plus ten percent.
    expect(within(dialog).getByText("2")).toBeTruthy();
    expect(within(dialog).getByText("660.0 MB")).toBeTruthy();
    expect(within(dialog).getByText("60 seconds")).toBeTruthy();
  });

  it("states truthfully when cleanup is not enabled on this Mac", async () => {
    const disabled = new MockGuardianClient({ cleanupEnabled: false });
    renderApp(disabled);
    await goTo("Space sources");
    fireEvent.click(await selectionCheckbox("Library/Caches"));
    fireEvent.click(screen.getByRole("button", { name: "Prepare cleanup preview" }));

    expect(await screen.findByText("Cleanup is not enabled on this Mac.")).toBeTruthy();
    expect(screen.getByText(/nothing here to switch on/)).toBeTruthy();
    expect(screen.queryByRole("region", { name: "Cleanup preview" })).toBeNull();
    disabled.dispose();
  });
});

describe("cleanup runs in the journal", () => {
  it("labels the run and reports outcomes factually", async () => {
    renderApp();
    await goTo("Run journal");

    const label = await screen.findByText("Cleanup · moved to Trash");
    const row = label.closest("li") as HTMLElement;
    expect(within(row).getByText("guardian.cleanup.trash v1")).toBeTruthy();
    expect(
      within(row).getByText("Moved 12 items · 1.2 GB to Trash · 2 skipped because they changed"),
    ).toBeTruthy();
    expect(within(row).getByText("Skipped — changed since the scan")).toBeTruthy();
    expect(within(row).getByText("Not attempted — a bound was reached")).toBeTruthy();
    expect(within(row).getByText(/space is not reclaimed until the Trash is emptied/)).toBeTruthy();
    expect(within(row).queryByRole("button")).toBeNull();
  });
});
