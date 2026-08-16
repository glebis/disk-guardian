import { useEffect, useMemo, useState } from "react";
import HandoffDialog from "./components/HandoffDialog";
import { GuardianProvider, createGuardianClient, useGuardianResource } from "./guardian";
import type { GuardianClient } from "./guardian/types";
import Journal from "./views/Journal";
import Overview from "./views/Overview";
import Settings from "./views/Settings";
import Sources from "./views/Sources";
import CleanupReview from "./views/CleanupReview";

type View = "overview" | "sources" | "cleanup-review" | "runs" | "settings";

/** localStorage key for the Cenno notifications preference. */
const NOTIFICATIONS_KEY = "disk-guardian:cenno-notifications";

const NAV: Array<{ id: View; label: string; glyph: string }> = [
  { id: "overview", label: "Overview", glyph: "◒" },
  { id: "sources", label: "Space sources", glyph: "≋" },
  { id: "runs", label: "Run journal", glyph: "↻" },
  { id: "settings", label: "Settings", glyph: "⌁" },
];

function Mark() {
  return (
    <svg viewBox="0 0 32 32" aria-hidden="true" className="mark">
      <path d="M6 9.5 16 4l10 5.5v12L16 28 6 21.5z" fill="none" stroke="currentColor" strokeWidth="1.8" />
      <path d="M6 17h20M10 12.2h12M11 22h10" fill="none" stroke="currentColor" strokeWidth="1.8" />
    </svg>
  );
}

/** Titlebar service indicator: reads the real execution state, never assumes it. */
function ServiceState() {
  const security = useGuardianResource("security-shell", (client) => client.getSecurityStatus());
  const { reload } = security;
  // The indicator must recover when the service comes back: re-check on a
  // heartbeat instead of latching the first result forever.
  useEffect(() => {
    const timer = setInterval(reload, 15_000);
    return () => clearInterval(timer);
  }, [reload]);
  const execution = security.data?.execution;
  const tone = security.error || !execution ? "unknown" : execution.status;
  const label = security.error
    ? "Service unreachable"
    : !execution
      ? "Checking service"
      : execution.status === "available"
        ? "Monitoring"
        : `Execution ${execution.status}`;
  return (
    <p className={`service-state ${tone}`}>
      <span aria-hidden="true" />
      {label}
    </p>
  );
}

function App({ client }: { client?: GuardianClient }) {
  const resolved = useMemo(() => client ?? createGuardianClient(), [client]);
  return (
    <GuardianProvider client={resolved}>
      <Workspace />
    </GuardianProvider>
  );
}

function Workspace() {
  const [view, setView] = useState<View>("overview");
  const [showHandoff, setShowHandoff] = useState(false);
  // Persisted on this Mac (localStorage), matching the toggle's "Stored on
  // this Mac only" copy. Anything unreadable falls back to enabled.
  const [notifications, setNotifications] = useState(() => {
    try {
      return window.localStorage.getItem(NOTIFICATIONS_KEY) !== "off";
    } catch {
      return true;
    }
  });
  useEffect(() => {
    try {
      window.localStorage.setItem(NOTIFICATIONS_KEY, notifications ? "on" : "off");
    } catch {
      // Storage unavailable (private window); the toggle still works for the session.
    }
  }, [notifications]);
  // One reference instant per render keeps freshness and expiry judgements
  // consistent within a pass.
  const now = Date.now();

  return (
    <div className="shell">
      <header className={`titlebar${"__TAURI_INTERNALS__" in window ? " native" : ""}`}>
        {/* Decorative traffic lights are for the web prototype only; the
            native shell shows macOS's real window controls in the overlay. */}
        {!("__TAURI_INTERNALS__" in window) && (
          <div className="traffic" aria-hidden="true">
            <i />
            <i />
            <i />
          </div>
        )}
        <div className="product">
          <Mark />
          <span>Disk Guardian</span>
        </div>
        <ServiceState />
      </header>

      <div className="workspace">
        <aside className="sidebar" aria-label="Disk Guardian sections">
          <nav>
            {NAV.map((item) => (
              <button
                key={item.id}
                type="button"
                className={view === item.id || (view === "cleanup-review" && item.id === "sources") ? "nav-item active" : "nav-item"}
                aria-current={view === item.id || (view === "cleanup-review" && item.id === "sources") ? "page" : undefined}
                onClick={() => setView(item.id)}
              >
                <span aria-hidden="true">{item.glyph}</span>
                {item.label}
              </button>
            ))}
          </nav>
          <div className="trust-note">
            <span className="trust-icon" aria-hidden="true">
              ✓
            </span>
            <div>
              <strong>Approval required</strong>
              <small>Nothing moves without your approval in Personal Contracts</small>
            </div>
          </div>
        </aside>

        <main className="main">
          {view === "overview" && (
            <Overview
              now={now}
              onRequestScan={() => setShowHandoff(true)}
              onOpenSources={() => setView("sources")}
            />
          )}
          {view === "sources" && <Sources onOpenCleanupReview={() => setView("cleanup-review")} />}
          {view === "cleanup-review" && <CleanupReview onBack={() => setView("sources")} />}
          {view === "runs" && <Journal now={now} />}
          {view === "settings" && (
            <Settings notifications={notifications} onNotifications={setNotifications} />
          )}
        </main>
      </div>

      {showHandoff && <HandoffDialog onClose={() => setShowHandoff(false)} />}
    </div>
  );
}

export default App;
