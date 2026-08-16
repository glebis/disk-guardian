// Renders the real cleanup-preview wire shape captured from the Guardian
// service (interop/fixtures/cleanup-preview-contract.json) through the review
// flow — the panel and the approval handoff both read nested `totals` and
// `compiledAt`; flat fields once crashed this flow in production.

import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import App from "./App";
import { MockGuardianClient } from "./guardian/mock";
import type { CleanupPreviewManifest, GuardianClient } from "./guardian/types";
import fixtureJson from "../../interop/fixtures/cleanup-preview-contract.json";

const manifest = fixtureJson.getCleanupPreview as unknown as CleanupPreviewManifest;

/** Serves the real fixture for both preview calls; everything else is the mock. */
function previewClient(): GuardianClient {
  const base = new MockGuardianClient({ now: () => Date.now(), stepIntervalMs: 900 });
  return new Proxy(base, {
    get(target, property, receiver) {
      if (property === "createCleanupPreview") return async () => manifest;
      if (property === "getCleanupPreview") return async () => manifest;
      return Reflect.get(target, property, receiver);
    },
  });
}

afterEach(() => cleanup());

describe("cleanup preview contract fixture", () => {
  it("renders the compiled preview and the handoff terms from the wire shape", async () => {
    render(<App client={previewClient()} />);
    fireEvent.click(screen.getByRole("button", { name: "Space sources" }));
    fireEvent.click(await screen.findByRole("button", { name: "Review cleanup candidates" }));
    // The preset selection initializes in an effect after the evidence loads;
    // the button sits disabled until then, so wait for it to arm.
    const prepare = await screen.findByRole("button", { name: "Prepare cleanup preview" });
    await waitFor(() => expect(prepare).toHaveProperty("disabled", false));
    fireEvent.click(prepare);

    const panel = await screen.findByRole("region", { name: "Cleanup preview" });
    // 2 598 400 647 bytes across 4 entries, compiled 2026-08-16T16:33:31Z.
    expect(within(panel).getByText(/Compiled by the Guardian service/)).toBeTruthy();
    expect(within(panel).queryByText(/Invalid Date|NaN/)).toBeNull();
    expect(within(panel).getByText("4 entries, estimated total")).toBeTruthy();
    expect(within(panel).getByText("2.6 GB")).toBeTruthy();
    expect(within(panel).getByText("preview-ea7a4fb92c03b977")).toBeTruthy();

    fireEvent.click(within(panel).getByRole("button", { name: "Request cleanup approval" }));
    const dialog = await screen.findByRole("dialog", { name: "Request cleanup approval" });
    // Maximum entries reads totals.entryCount; maximum bytes reads
    // totals.estimatedBytes plus ten percent headroom, rounded up to a MB.
    expect(within(dialog).getByText("Maximum entries").closest("div")?.textContent).toContain("4");
    expect(within(dialog).getByText("Maximum bytes").closest("div")?.textContent).toContain("2.9 GB");
  });
});
