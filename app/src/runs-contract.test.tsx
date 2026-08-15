// Renders the real get_runs response captured from the Guardian service
// (interop/fixtures/get-runs-cleanup-contract.json) through the Journal view.
// If the service's wire shape and the UI's reading of it drift apart again,
// this test fails before a release does.

import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import App from "./App";
import { MockGuardianClient } from "./guardian/mock";
import type { GuardianClient, RunsSnapshot } from "./guardian/types";
// The real get_runs reply captured from the Guardian service (repo root).
import fixtureJson from "../../interop/fixtures/get-runs-cleanup-contract.json";

const fixture = fixtureJson as unknown as RunsSnapshot;

function fixtureClient(): GuardianClient {
  const base = new MockGuardianClient({ now: () => Date.now(), stepIntervalMs: 900 });
  return new Proxy(base, {
    get(target, property, receiver) {
      if (property === "getRuns") return async () => fixture;
      return Reflect.get(target, property, receiver);
    },
  });
}

afterEach(() => cleanup());

describe("get_runs contract fixture", () => {
  it("renders real cleanup runs with their outcome counts and moved bytes", async () => {
    render(<App client={fixtureClient()} />);
    fireEvent.click(screen.getByRole("button", { name: "Run journal" }));

    // authorization-926a039e… — 5 entries, 3.38 GB moved to Trash.
    const fiveItemSummary = await screen.findByText("Moved 5 items · 3.4 GB to Trash");
    const fiveItemRow = fiveItemSummary.closest("li");
    expect(fiveItemRow).toBeTruthy();
    const movedFact = within(fiveItemRow as HTMLElement)
      .getByText("Moved to Trash")
      .closest("div");
    expect(within(movedFact as HTMLElement).getByText("5")).toBeTruthy();

    // authorization-94e5154c… — 1 entry, 1.09 GB moved to Trash.
    expect(screen.getByText("Moved 1 item · 1.1 GB to Trash")).toBeTruthy();
  });

  it("renders real scan runs with observed bytes from the canonical result shape", async () => {
    render(<App client={fixtureClient()} />);
    fireEvent.click(screen.getByRole("button", { name: "Run journal" }));

    // Scan results carry observedBytes (not bytes); both fixture scans are partial.
    expect(
      await screen.findByText("1 files · 36 bytes observed · partial coverage · no changes made"),
    ).toBeTruthy();
    expect(
      screen.getByText("5,000 files · 667.6 MB observed · partial coverage · no changes made"),
    ).toBeTruthy();
  });
});
