// Renders the real get_diagnostics wire shape captured from the Guardian
// service (interop/fixtures/get-diagnostics-contract.json) through the Space
// sources view — including the growth comparison, whose shape the app once
// invented (comparedTo/deltas) instead of reading (previousObservedAt/scopes).

import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import App from "./App";
import { MockGuardianClient } from "./guardian/mock";
import type { DiagnosticsSnapshot, GuardianClient } from "./guardian/types";
import fixtureJson from "../../interop/fixtures/get-diagnostics-contract.json";

const fixture = fixtureJson as unknown as DiagnosticsSnapshot;

/** Serves the fixture for diagnostics; everything else is the mock. */
function diagnosticsClient(diagnostics: DiagnosticsSnapshot): GuardianClient {
  const base = new MockGuardianClient({ now: () => Date.now(), stepIntervalMs: 900 });
  return new Proxy(base, {
    get(target, property, receiver) {
      if (property === "getDiagnostics") return async () => diagnostics;
      return Reflect.get(target, property, receiver);
    },
  });
}

afterEach(() => cleanup());

describe("get_diagnostics contract fixture", () => {
  it("renders real candidates, coverage, and the stop reason", async () => {
    render(<App client={diagnosticsClient(fixture)} />);
    fireEvent.click(screen.getByRole("button", { name: "Space sources" }));

    // The fresh scan's top cluster: pending is only half of pen-updater, so
    // the chain stays expanded with the deeper rows marked as inside it.
    expect(await screen.findByText("pen-updater")).toBeTruthy();
    expect(screen.getByText("Pen-1.2.5-mac-arm64.zip")).toBeTruthy();
    expect(screen.getAllByText("inside pen-updater").length).toBeGreaterThan(0);
    expect(screen.getByText("gdd-reels")).toBeTruthy();
    expect(screen.getByText("ms-playwright")).toBeTruthy();

    // The limits strip reads the real stop reason and coverage flag.
    expect(screen.getAllByText(/The scan stopped at the maximum directory depth\./).length).toBeGreaterThan(0);
    expect(screen.getByText("Partial — some areas were not reached")).toBeTruthy();
  });

  it("renders per-scope growth from the scopes delta map", async () => {
    // Every scope shrank in the captured window; flip one sign to exercise
    // the growth line against the real wire shape.
    const growing: DiagnosticsSnapshot = {
      ...fixture,
      growth: fixture.growth && {
        ...fixture.growth,
        scopes: {
          ...fixture.growth.scopes,
          "user.caches": { bytesDelta: "31000000", filesDelta: 2 },
        },
      },
    };
    render(<App client={diagnosticsClient(growing)} />);
    fireEvent.click(screen.getByRole("button", { name: "Space sources" }));

    expect(await screen.findByText(/\+31\.0 MB since/)).toBeTruthy();
  });
});
