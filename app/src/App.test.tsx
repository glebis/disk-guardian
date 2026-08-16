import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { MockGuardianClient } from "./guardian/mock";
import { GuardianClientError, type GuardianClient } from "./guardian/types";
import { stopReasonSentence } from "./strings";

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

/** Delegates to the base client except for the overridden methods. */
function wrapClient(base: GuardianClient, overrides: Partial<GuardianClient>): GuardianClient {
  return new Proxy(base, {
    get(target, property, receiver) {
      const override = (overrides as Record<string | symbol, unknown>)[property];
      return override !== undefined ? override : Reflect.get(target, property, receiver);
    },
  });
}

async function openCleanupReview() {
  await goTo("Space sources");
  fireEvent.click(await screen.findByRole("button", { name: "Review cleanup candidates" }));
  expect(await screen.findByRole("heading", { name: "Review files before cleanup" })).toBeTruthy();
}

function clearCleanupSelection() {
  fireEvent.click(screen.getByRole("button", { name: "Custom" }));
  for (const checkbox of screen.getAllByRole<HTMLInputElement>("checkbox")) {
    if (checkbox.checked) fireEvent.click(checkbox);
  }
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
  it("renders exactly three unshadowed web-only window controls", () => {
    const { container } = renderApp();
    const controls = [...container.querySelectorAll<HTMLElement>(".traffic i")];
    expect(controls).toHaveLength(3);
    for (const control of controls) {
      expect(["", "none"]).toContain(getComputedStyle(control).boxShadow);
    }
  });

  it("navigates between the four views", async () => {
    renderApp();
    expect(await screen.findByRole("heading", { name: "Space is critically low" })).toBeTruthy();

    await goTo("Space sources");
    expect(await screen.findByRole("heading", { name: "Space sources" })).toBeTruthy();

    await goTo("Run journal");
    expect(await screen.findByRole("heading", { name: "Run journal" })).toBeTruthy();

    await goTo("Settings");
    expect(await screen.findByRole("heading", { name: "Settings" })).toBeTruthy();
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
    fireEvent.click(screen.getByRole("button", { name: "Review cleanup candidates" }));
    await screen.findByRole("heading", { name: "Review files before cleanup" });
    clearCleanupSelection();
    fireEvent.click(await selectionCheckbox("Library/Caches/@granolaelectron-updater"));
    fireEvent.click(screen.getByRole("button", { name: "Prepare cleanup preview" }));
    const panel = await screen.findByRole("region", { name: "Cleanup preview" });
    expect(within(panel).getByRole("button").textContent).toBe("Request cleanup approval");
  });

  it("hands off to Personal Contracts without granting any cleanup authority", async () => {
    renderApp();
    fireEvent.click(await screen.findByRole("button", { name: "Request another scan" }));
    const dialog = screen.getByRole("dialog", { name: "Request a bounded scan" });
    expect(within(dialog).getByText("Not part of this authorization")).toBeTruthy();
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
  it("states bytes, share, reasons and what the last cleanup moved", async () => {
    renderApp();
    expect(await screen.findByText(/6\.4 GB available of 494\.4 GB/)).toBeTruthy();
    expect(screen.getByText(/available bytes below critical threshold/)).toBeTruthy();
    // Derived from the journal, not asserted: this Mac has one terminal cleanup.
    expect(screen.getByText(/Last cleanup: 12 items moved to Trash/)).toBeTruthy();
  });

  it("keeps the severity headline when the sample is stale", async () => {
    vi.setSystemTime(FIXED_NOW + 30 * 60 * 1000);
    renderApp();
    expect(await screen.findByRole("heading", { name: "Space is critically low" })).toBeTruthy();
    expect(screen.getByText(/observed .* ago, now stale/)).toBeTruthy();
  });

  it("keeps every strata label outside the vessel when available is a sliver", async () => {
    renderApp();
    // Available is 1.29% of the volume here — the case where a label drawn
    // inside the cap used to clip against the vessel's curve.
    const plot = (await screen.findByText("Storage strata")).closest("figure") as HTMLElement;
    const vessel = plot.querySelector(".vessel") as HTMLElement;
    expect(vessel).toBeTruthy();
    expect(vessel.textContent).toBe("");

    // Everything the vessel used to say now lives in the readout column.
    expect(within(plot).getByText("Available")).toBeTruthy();
    expect(within(plot).getByText(/6\.4 GB · 1\.29% of the volume/)).toBeTruthy();
    expect(within(plot).getByText(/Critical boundary · 20 GB — available is below it/)).toBeTruthy();
    expect(within(plot).getByText("Observed by bounded scan")).toBeTruthy();
  });

  it("labels the compressed span rather than drawing it to scale", async () => {
    renderApp();
    const plot = (await screen.findByText("Storage strata")).closest("figure") as HTMLElement;
    expect(within(plot).getByText("486.9 GB not sampled")).toBeTruthy();
    expect(within(plot).getByText(/Compressed here · 98\.48% of the volume was never looked at/)).toBeTruthy();

    // The break has a fixed height; the two scaled bands share the remainder.
    const vessel = plot.querySelector(".vessel") as HTMLElement;
    const heights = [...vessel.querySelectorAll(".band")].map((band) =>
      Number.parseFloat((band as HTMLElement).style.height),
    );
    expect(heights).toHaveLength(3);
    expect(heights[1]).toBe(76);
    expect(heights[0] + heights[2]).toBe(264);
    expect(heights[0]).toBeGreaterThan(heights[2]);
  });

  it("states a single-scope sample in words instead of a 100% share", async () => {
    const snapshot = await client.getDiagnostics();
    const single: GuardianClient = {
      ...client,
      getStatus: () => client.getStatus(),
      getDiagnostics: async () => ({
        ...snapshot,
        report: {
          ...snapshot.report,
          scopes: snapshot.report.scopes.filter((scope) => scope.id === "user.caches"),
        },
      }),
      getRuns: () => client.getRuns(),
      getSecurityStatus: () => client.getSecurityStatus(),
      getMonitoringPolicy: () => client.getMonitoringPolicy(),
      updateMonitoringPolicy: (revision: number, policy) =>
        client.updateMonitoringPolicy(revision, policy),
      startScan: (id: string) => client.startScan(id),
      cancelRun: (id: string) => client.cancelRun(id),
      createCleanupPreview: (entries) => client.createCleanupPreview(entries),
      getCleanupPreview: (ref: string) => client.getCleanupPreview(ref),
    };

    renderApp(single);
    expect(await screen.findByText("The entire sample is User caches")).toBeTruthy();
    expect(screen.queryByText(/100\.0% of sample/)).toBeNull();
  });

  it("keeps sample-composition shares within the sample they describe", async () => {
    renderApp();
    const mix = (await screen.findByText(/Sample composition/)).closest("div") as HTMLElement;
    const snapshot = await client.getDiagnostics();

    let scopeTotal = 0n;
    for (const scope of snapshot.report.scopes) scopeTotal += BigInt(scope.bytes);
    // The per-scope totals are disjoint; the report total must agree with them.
    expect(scopeTotal.toString()).toBe(snapshot.report.totals.bytes);

    const shares = [...mix.querySelectorAll(".sample-mix-value")].map((node) => {
      const match = /([\d.]+)% of sample/.exec(node.textContent ?? "");
      return Number(match![1]);
    });
    expect(shares).toHaveLength(snapshot.report.scopes.length);
    for (const share of shares) expect(share).toBeLessThanOrEqual(100);
    const sum = shares.reduce((total, share) => total + share, 0);
    expect(sum).toBeLessThanOrEqual(100.1);
    expect(sum).toBeGreaterThan(99.5);

    // Each row states the scope's own observed bytes, not a candidate sum.
    expect(within(mix).getByText(/486\.3 MB · 45\.6% of sample/)).toBeTruthy();
    expect(within(mix).getByText(/512\.3 MB · 48\.0% of sample/)).toBeTruthy();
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

  it("keeps watching a delivered cleanup authorization so a service-started run appears", async () => {
    let getRunsCalls = 0;
    const watching = derivedClient({
      getRuns: async () => {
        getRunsCalls += 1;
        return {
          schemaVersion: 1 as const,
          sequence: 1,
          runs: [
            {
              authorizationId: "authorization-cleanup-imported",
              profileId: "guardian.cleanup.trash",
              profileVersion: 1,
              expiresAt: new Date(FIXED_NOW + 900_000).toISOString(),
              status: "imported" as const,
              progress: 0,
            },
          ],
          events: [],
        };
      },
    });
    renderApp(watching);
    await goTo("Run journal");
    await screen.findByText("authorization-cleanup-imported");
    const before = getRunsCalls;

    // Nothing is executing, so the fast 1.5 s cadence stays off…
    await act(async () => {
      await vi.advanceTimersByTimeAsync(5000);
    });
    expect(getRunsCalls).toBe(before);

    // …but the journal still re-checks on the slow cadence, because the
    // service can claim and start this authorization at any moment.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(16_000);
    });
    expect(getRunsCalls).toBeGreaterThan(before);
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
  it("separates the session-only Automation prototype from Guardian monitoring policy", async () => {
    renderApp();
    await goTo("Settings");
    fireEvent.click(await screen.findByRole("tab", { name: "Automation" }));

    expect(screen.getByRole("heading", { name: "Safe Autopilot" })).toBeTruthy();
    expect(screen.getByText("Always required")).toBeTruthy();
    expect(screen.getByText("~/Library/Caches/DesignTools")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Remove eligible folder" }));
    expect(screen.queryByText("~/Library/Caches/DesignTools")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Save automation prototype" }));
    expect(screen.getByText(/saved for this session/i)).toBeTruthy();
    expect(screen.getByText(/Guardian configuration is unchanged/i)).toBeTruthy();
  });

  it("keeps the notifications choice across launches, as its copy promises", async () => {
    window.localStorage.removeItem("disk-guardian:cenno-notifications");
    renderApp();
    await goTo("Settings");
    const toggle = (await screen.findByRole("checkbox", {
      name: "Cenno notifications",
    })) as HTMLInputElement;
    expect(toggle.checked).toBe(true);

    fireEvent.click(toggle);
    expect(toggle.checked).toBe(false);
    cleanup();

    // A fresh mount reads the stored choice instead of resetting to on.
    renderApp();
    await goTo("Settings");
    const retoggled = (await screen.findByRole("checkbox", {
      name: "Cenno notifications",
    })) as HTMLInputElement;
    expect(retoggled.checked).toBe(false);
    window.localStorage.removeItem("disk-guardian:cenno-notifications");
  });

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
    expect(await screen.findByRole("heading", { name: "Space sources" })).toBeTruthy();
    expect(screen.getByText("Diagnostic evidence is unavailable.")).toBeTruthy();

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
  it("keeps Sources diagnostic-only and opens a separate preset-based review screen", async () => {
    renderApp();
    await goTo("Space sources");
    expect(await screen.findByRole("button", { name: "Review cleanup candidates" })).toBeTruthy();
    expect(screen.queryByRole("checkbox")).toBeNull();

    await openCleanupReview();
    expect(screen.getByRole("button", { name: "Verified safe" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Caches only" })).toBeTruthy();
    expect(screen.getByRole("button", { name: "Custom" })).toBeTruthy();
    expect(screen.getByText("Always required")).toBeTruthy();
    expect(screen.getByRole("button", { name: /Back to space sources/ })).toBeTruthy();
  });

  it("sums the selection and offers no checkbox outside the cleanup roots", async () => {
    renderApp();
    await openCleanupReview();

    // One per cluster root in an allowed scope: two cache chains, DerivedData,
    // Downloads. Trash and the nested rows carry none.
    expect(screen.getAllByRole("checkbox")).toHaveLength(4);
    clearCleanupSelection();

    fireEvent.click(await selectionCheckbox("Developer/Xcode/DerivedData"));
    expect(screen.getByText(/1 item · 411\.8 MB selected/)).toBeTruthy();

    fireEvent.click(await selectionCheckbox("Library/Caches/@granolaelectron-updater"));
    expect(screen.getByText(/2 items · 683\.8 MB selected/)).toBeTruthy();

    fireEvent.click(await selectionCheckbox("Library/Caches/@granolaelectron-updater"));
    expect(screen.getByText(/1 item · 411\.8 MB selected/)).toBeTruthy();
  });

  it("shows the exact entries, the preview identity and the not-approval statement", async () => {
    renderApp();
    await openCleanupReview();
    clearCleanupSelection();
    fireEvent.click(await selectionCheckbox("Developer/Xcode/DerivedData"));
    fireEvent.click(await selectionCheckbox("Library/Caches/@granolaelectron-updater"));
    fireEvent.click(screen.getByRole("button", { name: "Prepare cleanup preview" }));

    const panel = await screen.findByRole("region", { name: "Cleanup preview" });
    const rows = within(panel).getAllByRole("row");
    // Canonical order (spec §4.4): scopeId, then relative path.
    expect(rows[1].textContent).toContain("~/Library/Caches/@granolaelectron-updater");
    expect(rows[2].textContent).toContain("~/Developer/Xcode/DerivedData");
    expect(within(panel).getAllByText("scan estimate")).toHaveLength(2);
    expect(within(panel).getByText(/683\.8 MB/)).toBeTruthy();
    expect(within(panel).getByText("Diagnostic evidence is not cleanup approval.")).toBeTruthy();
    expect(
      within(panel).getByText(/revalidated immediately before it is moved/),
    ).toBeTruthy();
    expect(within(panel).getByText(/put back in Finder/)).toBeTruthy();
    expect(within(panel).getByText(/partial, not failed/)).toBeTruthy();

    const summary = await client.createCleanupPreview([
      { scope: "user.developer-builds", relativePath: "Developer/Xcode/DerivedData" },
      { scope: "user.caches", relativePath: "Library/Caches/@granolaelectron-updater" },
    ]);
    expect(within(panel).getByText(summary.previewRef)).toBeTruthy();

    fireEvent.click(within(panel).getByRole("button", { name: "Request cleanup approval" }));
    const dialog = await screen.findByRole("dialog", { name: "Request cleanup approval" });
    expect(within(dialog).getByText("guardian.cleanup.trash v1")).toBeTruthy();
    expect(within(dialog).getByText("Move to Trash, reversible in Finder")).toBeTruthy();
    expect(within(dialog).getByText(summary.previewRef)).toBeTruthy();
    // maxEntries is the selection count; maxBytes the estimate plus ten percent.
    expect(within(dialog).getByText("2")).toBeTruthy();
    expect(within(dialog).getByText("753.0 MB")).toBeTruthy();
    expect(within(dialog).getByText("60 seconds")).toBeTruthy();
  });

  it("states truthfully when cleanup is not enabled on this Mac", async () => {
    const disabled = new MockGuardianClient({ cleanupEnabled: false });
    renderApp(disabled);
    await openCleanupReview();
    clearCleanupSelection();
    fireEvent.click(await selectionCheckbox("Library/Caches/@granolaelectron-updater"));
    fireEvent.click(screen.getByRole("button", { name: "Prepare cleanup preview" }));

    expect(await screen.findByText("Cleanup is not enabled on this Mac.")).toBeTruthy();
    expect(screen.getByText(/nothing here to switch on/)).toBeTruthy();
    // The state is not a dead end: it names the real enablement path.
    expect(screen.getByText(/cleanupEnabled/)).toBeTruthy();
    expect(screen.getByText(/operator runbook/)).toBeTruthy();
    expect(screen.queryByRole("region", { name: "Cleanup preview" })).toBeNull();
    disabled.dispose();
  });

  it("explains a stale-selection rejection and offers to reload the evidence", async () => {
    const stale = wrapClient(client, {
      createCleanupPreview: () => Promise.reject(
        new GuardianClientError("preview_invalid_selection", "selection could not be compiled"),
      ),
    });
    renderApp(stale);
    await openCleanupReview();
    fireEvent.click(screen.getByRole("button", { name: "Prepare cleanup preview" }));

    expect(await screen.findByText(/no longer matches what is on this Mac/)).toBeTruthy();
    expect(screen.getByText("preview_invalid_selection")).toBeTruthy();
    expect(screen.queryByText(/gave no reason this app can explain/)).toBeNull();
    expect(screen.getByRole("button", { name: "Reload evidence" })).toBeTruthy();
  });

  it("warns when the scan behind the review is stale", async () => {
    const stale = wrapClient(client, {
      getDiagnostics: async () => {
        const snapshot = await client.getDiagnostics();
        return {
          ...snapshot,
          report: {
            ...snapshot.report,
            observedAt: new Date(FIXED_NOW - 3 * 24 * 60 * 60 * 1000).toISOString(),
          },
        };
      },
    });
    renderApp(stale);
    await openCleanupReview();

    expect(await screen.findByText(/This scan is stale — observed 3 days ago/)).toBeTruthy();
    expect(screen.getByText(/disk-guardian scan/)).toBeTruthy();
    expect(screen.getByRole("button", { name: "Reload evidence" })).toBeTruthy();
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

  it("reserves the 'moved to Trash' outcome chip for finished cleanup runs", async () => {
    const runningCleanup = derivedClient({
      getRuns: async () => ({
        schemaVersion: 1,
        sequence: 1,
        runs: [
          {
            authorizationId: "authorization-cleanup-running",
            profileId: "guardian.cleanup.trash",
            profileVersion: 1,
            expiresAt: new Date(FIXED_NOW + 900_000).toISOString(),
            status: "running" as const,
            progress: 40,
            startedAt: new Date(FIXED_NOW - 5_000).toISOString(),
          },
        ],
        events: [],
      }),
    });
    renderApp(runningCleanup);
    await goTo("Run journal");

    const chip = await screen.findByText("Cleanup");
    const row = chip.closest("li") as HTMLElement;
    // A run still in flight has moved nothing; the chip must not claim it has.
    expect(within(row).queryByText(/moved to Trash/)).toBeNull();
    expect(within(row).getByText("Running")).toBeTruthy();
  });
});

describe("candidate grouping", () => {
  it("collapses a containment chain to its shallowest entry", async () => {
    renderApp();
    await goTo("Space sources");

    expect(await screen.findByText("@granolaelectron-updater")).toBeTruthy();
    // The chain's deeper members are named only in the detail line.
    expect(screen.queryByText("pending")).toBeNull();
    expect(
      screen.getByText("contains …/pending/Granola-7.469.1-mac-universal.zip"),
    ).toBeTruthy();

    expect(screen.getByText("Chrome")).toBeTruthy();
    expect(screen.queryByText("Cache_Data")).toBeNull();
    expect(screen.getByText("contains …/Default/Cache/Cache_Data")).toBeTruthy();
  });

  it("keeps a genuinely smaller child visible but not separately selectable", async () => {
    renderApp();
    await goTo("Space sources");

    const child = await screen.findByText("ModuleCache.noindex");
    const row = child.closest("li") as HTMLElement;
    expect(within(row).getByText("inside DerivedData")).toBeTruthy();
    expect(within(row).queryByRole("checkbox")).toBeNull();
  });

  it("heads each scope with its de-duplicated total and drops rank markers", async () => {
    renderApp();
    await goTo("Space sources");

    // 272 MB + 183.6 MB: each chain counted once, not once per candidate.
    expect(await screen.findByText(/User caches · 455\.6 MB observed/)).toBeTruthy();
    // The 62.4 MB child sits inside the 411.8 MB parent and is not added.
    expect(screen.getByText(/Developer builds · 411\.8 MB observed/)).toBeTruthy();
    expect(screen.getByText(/Trash · 14\.2 MB observed/)).toBeTruthy();

    for (const marker of ["01", "02", "03"]) {
      expect(screen.queryByText(marker)).toBeNull();
    }
  });
});

/** Wraps the mock, overriding only what a case needs. */
function derivedClient(overrides: Partial<GuardianClient>): GuardianClient {
  return {
    getStatus: () => client.getStatus(),
    getDiagnostics: () => client.getDiagnostics(),
    getRuns: () => client.getRuns(),
    getSecurityStatus: () => client.getSecurityStatus(),
    getMonitoringPolicy: () => client.getMonitoringPolicy(),
    updateMonitoringPolicy: (revision: number, policy) =>
      client.updateMonitoringPolicy(revision, policy),
    startScan: (id: string) => client.startScan(id),
    cancelRun: (id: string) => client.cancelRun(id),
    createCleanupPreview: (entries) => client.createCleanupPreview(entries),
    getCleanupPreview: (ref: string) => client.getCleanupPreview(ref),
    ...overrides,
  };
}

describe("copy accuracy", () => {
  it("states the stop reason as a whole sentence", async () => {
    expect(stopReasonSentence([])).toBe("The scan covered every scope completely.");
    expect(stopReasonSentence(["max_files"])).toBe(
      "The scan stopped at the maximum file count.",
    );
    expect(stopReasonSentence(["max_files", "max_depth"])).toBe(
      "The scan stopped at the maximum file count and the maximum directory depth.",
    );

    renderApp();
    // Same words on Overview and on Space sources.
    expect(await screen.findByText(/The scan stopped at the maximum file count\./)).toBeTruthy();
    await goTo("Space sources");
    expect(await screen.findByText("The scan stopped at the maximum file count.")).toBeTruthy();
  });

  it("says 'Request a scan' until a run has completed", async () => {
    const noRuns = derivedClient({
      getRuns: async () => ({ schemaVersion: 1, sequence: 1, runs: [], events: [] }),
    });
    renderApp(noRuns);
    expect(await screen.findByRole("button", { name: "Request a scan" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Request another scan" })).toBeNull();
    cleanup();

    renderApp();
    expect(await screen.findByRole("button", { name: "Request another scan" })).toBeTruthy();
  });

  it("explains an error and labels its code instead of leaking the service message", async () => {
    renderApp(unreachableClient());
    expect(
      await screen.findByText(/The Guardian service isn't answering\. Try again/),
    ).toBeTruthy();
    const code = screen.getAllByText("socket_unavailable")[0];
    expect(code.closest("p")?.textContent).toContain("Error code");
    expect(screen.queryByText(/socket is closed/)).toBeNull();
    cleanup();

    const strange = derivedClient({
      getDiagnostics: () =>
        Promise.reject(new GuardianClientError("teapot", "No authorization guardian-x is present.")),
    });
    renderApp(strange);
    await goTo("Space sources");
    expect(await screen.findByText(/gave no reason this app can explain/)).toBeTruthy();
    expect(screen.queryByText(/No authorization guardian-x is present/)).toBeNull();
  });

  it("edits shares as percentages and stores them as basis points", async () => {
    renderApp();
    await goTo("Settings");
    const warning = (await screen.findByLabelText("Warning share")) as HTMLInputElement;
    expect(warning.value).toBe("10");
    expect(document.getElementById("warningSharePercent-hint")?.textContent).toBe(
      "Share of the volume, as a percentage. Stored as 1,000 basis points.",
    );
    expect(screen.queryByText(/basis points between 0 and 10000/)).toBeNull();

    fireEvent.change(warning, { target: { value: "12.345" } });
    fireEvent.click(screen.getByRole("button", { name: "Save thresholds" }));
    expect(
      await screen.findByText("Enter a percentage between 0 and 100, up to two decimals."),
    ).toBeTruthy();

    fireEvent.change(warning, { target: { value: "12.34" } });
    fireEvent.click(screen.getByRole("button", { name: "Save thresholds" }));
    await waitFor(() => expect(screen.getByText(/Policy revision 4/)).toBeTruthy());
    const saved = await client.getMonitoringPolicy();
    expect(saved.policy.warningBasisPoints).toBe(1234);
  });
});
