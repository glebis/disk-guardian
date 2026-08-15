import { useEffect, useState, type FormEvent } from "react";
import DegradedBanner from "../components/DegradedBanner";
import { asGuardianError, useGuardianClient, useGuardianResource } from "../guardian";
import {
  basisPointsToPercent,
  bytesToGigabytes,
  formatBytes,
  gigabytesToBytes,
  parseBytes,
  percentToBasisPoints,
} from "../guardian/format";
import type { GuardianClientError, MonitoringPolicy } from "../guardian/types";

interface FormState {
  warningGb: string;
  criticalGb: string;
  /** Percentages, as typed. Basis points remain the stored and wire unit. */
  warningSharePercent: string;
  criticalSharePercent: string;
}

function toForm(policy: MonitoringPolicy): FormState {
  return {
    warningGb: bytesToGigabytes(policy.warningBytes),
    criticalGb: bytesToGigabytes(policy.criticalBytes),
    warningSharePercent: basisPointsToPercent(policy.warningBasisPoints),
    criticalSharePercent: basisPointsToPercent(policy.criticalBasisPoints),
  };
}

function validate(form: FormState): { errors: Partial<Record<keyof FormState, string>>; policy?: MonitoringPolicy } {
  const errors: Partial<Record<keyof FormState, string>> = {};
  const warningBytes = gigabytesToBytes(form.warningGb);
  const criticalBytes = gigabytesToBytes(form.criticalGb);
  if (warningBytes === null) errors.warningGb = "Enter a size in GB, for example 50 or 50.5.";
  if (criticalBytes === null) errors.criticalGb = "Enter a size in GB, for example 20.";

  const shareError = "Enter a percentage between 0 and 100, up to two decimals.";
  const warningBp = percentToBasisPoints(form.warningSharePercent);
  const criticalBp = percentToBasisPoints(form.criticalSharePercent);
  if (warningBp === null) errors.warningSharePercent = shareError;
  if (criticalBp === null) errors.criticalSharePercent = shareError;

  if (!errors.warningGb && !errors.criticalGb && parseBytes(criticalBytes!) > parseBytes(warningBytes!))
    errors.criticalGb = "The critical size must not exceed the warning size.";
  if (warningBp !== null && criticalBp !== null && criticalBp > warningBp)
    errors.criticalSharePercent = "The critical share must not exceed the warning share.";

  if (Object.keys(errors).length > 0) return { errors };
  return {
    errors,
    policy: {
      warningBytes: warningBytes!,
      criticalBytes: criticalBytes!,
      warningBasisPoints: warningBp!,
      criticalBasisPoints: criticalBp!,
    },
  };
}

function Settings({
  notifications,
  onNotifications,
}: {
  notifications: boolean;
  onNotifications: (value: boolean) => void;
}) {
  const client = useGuardianClient();
  const snapshot = useGuardianResource("policy", (c) => c.getMonitoringPolicy());
  const [form, setForm] = useState<FormState | null>(null);
  const [revision, setRevision] = useState<number | null>(null);
  const [errors, setErrors] = useState<Partial<Record<keyof FormState, string>>>({});
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<GuardianClientError | null>(null);
  const [section, setSection] = useState<"monitoring" | "automation">("monitoring");

  useEffect(() => {
    if (!snapshot.data) return;
    setForm(toForm(snapshot.data.policy));
    setRevision(snapshot.data.revision);
  }, [snapshot.data]);

  const update = (field: keyof FormState, value: string) => {
    setForm((previous) => (previous ? { ...previous, [field]: value } : previous));
    setMessage(null);
  };

  const save = async (event: FormEvent) => {
    event.preventDefault();
    if (!form || revision === null || saving) return;
    const result = validate(form);
    setErrors(result.errors);
    if (!result.policy) {
      setMessage(null);
      return;
    }
    setSaving(true);
    setSaveError(null);
    try {
      const next = await client.updateMonitoringPolicy(revision, result.policy);
      setRevision(next.revision);
      setForm(toForm(next.policy));
      setMessage(`Thresholds saved. Policy revision ${next.revision}.`);
    } catch (cause) {
      const error = asGuardianError(cause);
      if (error.code === "revision_conflict") {
        // Someone else changed the policy; discard this draft and show theirs.
        try {
          const current = await client.getMonitoringPolicy();
          setRevision(current.revision);
          setForm(toForm(current.policy));
          setMessage(
            `These settings were changed elsewhere. The current values (revision ${current.revision}) have been reloaded; review them and save again.`,
          );
        } catch (reloadCause) {
          setSaveError(asGuardianError(reloadCause));
        }
      } else {
        setSaveError(error);
      }
    } finally {
      setSaving(false);
    }
  };

  if (section === "automation") {
    return (
      <>
        <SettingsHeading />
        <SettingsSections section={section} onSection={setSection} />
        <AutomationPrototype />
      </>
    );
  }

  return (
    <>
      <SettingsHeading />
      <SettingsSections section={section} onSection={setSection} />

      {snapshot.error && (
        <DegradedBanner error={snapshot.error} what="Monitoring policy" onRetry={snapshot.reload} />
      )}
      {saveError && <DegradedBanner error={saveError} what="Saving the monitoring policy" />}

      <section className="settings-group">
        <div className="setting-row">
          <div>
            <strong id="notifications-label">Cenno notifications</strong>
            <p>Let Cenno notify you and open Disk Guardian when risk changes. Stored on this Mac only.</p>
          </div>
          <label className="switch">
            <input
              type="checkbox"
              checked={notifications}
              aria-labelledby="notifications-label"
              onChange={(event) => onNotifications(event.target.checked)}
            />
            <span />
          </label>
        </div>
      </section>

      {form && (
        <form className="policy-form" onSubmit={save} noValidate>
          <h2 className="section-title">Thresholds</h2>
          <p className="page-intro">
            Either limit can raise a state. Sizes are decimal GB and are stored as exact byte values.
          </p>

          <div className="field-grid">
            <Field
              id="warningGb"
              label="Warning size"
              hint="Notify when free space falls to this size."
              suffix="GB"
              value={form.warningGb}
              error={errors.warningGb}
              onChange={(value) => update("warningGb", value)}
              mirror={storedBytesNote(form.warningGb)}
            />
            <Field
              id="criticalGb"
              label="Critical size"
              hint="Escalate at this size."
              suffix="GB"
              value={form.criticalGb}
              error={errors.criticalGb}
              onChange={(value) => update("criticalGb", value)}
              mirror={storedBytesNote(form.criticalGb)}
            />
            <Field
              id="warningSharePercent"
              label="Warning share"
              hint="Share of the volume, as a percentage."
              mirror={storedShareNote(form.warningSharePercent)}
              suffix="%"
              value={form.warningSharePercent}
              error={errors.warningSharePercent}
              onChange={(value) => update("warningSharePercent", value)}
            />
            <Field
              id="criticalSharePercent"
              label="Critical share"
              hint="Share of the volume, as a percentage."
              mirror={storedShareNote(form.criticalSharePercent)}
              suffix="%"
              value={form.criticalSharePercent}
              error={errors.criticalSharePercent}
              onChange={(value) => update("criticalSharePercent", value)}
            />
          </div>

          <div className="form-actions">
            <button className="button primary" type="submit" disabled={saving || revision === null}>
              {saving ? "Saving…" : "Save thresholds"}
            </button>
            <span className="revision-note">
              Saving updates policy revision {revision ?? "unknown"}; changes made elsewhere are never overwritten.
            </span>
          </div>
          <p className="form-message" role="status" aria-live="polite">
            {message ?? ""}
          </p>
        </form>
      )}

      <h2 className="section-title">Guardian-owned operation</h2>
      <section className="settings-group">
        <div className="setting-row">
          <div>
            <strong>Monitoring</strong>
            <p>User LaunchAgent, every five minutes. Not editable from this app.</p>
          </div>
          <output className="healthy">Running</output>
        </div>
        <div className="setting-row">
          <div>
            <strong>Scan roots</strong>
            <p>Fixed compiled symbolic scopes. Paths cannot be supplied by an app or an agent.</p>
          </div>
          <output>Compiled</output>
        </div>
        <div className="setting-row">
          <div>
            <strong>Cleanup adapter</strong>
            <p>
              Whether cleanup is enabled is held by the Guardian service and is not settable from
              this app.
            </p>
          </div>
          <output>Controlled by the Guardian service</output>
        </div>
      </section>

      <aside className="boundary">
        <h2 className="small-heading">Which app owns what</h2>
        <p>
          Cenno owns notifications and suggestions. Disk Guardian owns monitoring, diagnostics, scan progress,
          settings, and reports. Personal Contracts owns approval.
        </p>
      </aside>
    </>
  );
}

function SettingsHeading() {
  return (
    <section className="page-heading">
      <div>
        <h1>Settings</h1>
        <p className="page-context">Quiet until it matters. Guardian preferences, stored on this Mac only.</p>
      </div>
    </section>
  );
}

function SettingsSections({
  section,
  onSection,
}: {
  section: "monitoring" | "automation";
  onSection: (section: "monitoring" | "automation") => void;
}) {
  return (
    <div className="settings-sections" role="tablist" aria-label="Settings sections">
      <button type="button" role="tab" aria-selected={section === "monitoring"} onClick={() => onSection("monitoring")}>
        Monitoring
      </button>
      <button type="button" role="tab" aria-selected={section === "automation"} onClick={() => onSection("automation")}>
        Automation
      </button>
    </div>
  );
}

function AutomationPrototype() {
  const [schedule, setSchedule] = useState("Daily at 19:00");
  const [folder, setFolder] = useState<string | null>("~/Library/Caches/DesignTools");
  const [message, setMessage] = useState("");

  return (
    <section className="automation-prototype" aria-labelledby="automation-title">
      <div className="automation-lead">
        <div>
          <span className="eyebrow">Interface prototype</span>
          <h2 id="automation-title">Safe Autopilot</h2>
          <p>Automatic bounded scans and a narrow preset, with every run recorded in the Journal.</p>
        </div>
        <span className="status-pill">Draft only</span>
      </div>

      <div className="automation-card">
        <label className="automation-row" htmlFor="automation-schedule">
          <span><strong>Schedule</strong><small>When a future Guardian integration would run the bounded scan.</small></span>
          <select id="automation-schedule" value={schedule} onChange={(event) => { setSchedule(event.target.value); setMessage(""); }}>
            <option>Daily at 19:00</option>
            <option>Weekly on Monday at 19:00</option>
            <option>Only when disk space is low</option>
          </select>
        </label>
        <div className="automation-row">
          <span><strong>Verified safe preset</strong><small>User caches and developer build artefacts only. Downloads and Trash excluded.</small></span>
          <output className="healthy">Selected</output>
        </div>
        <div className="automation-row">
          <span><strong>Approval boundary</strong><small>Automatic scanning never becomes automatic cleanup.</small></span>
          <output>Always required</output>
        </div>
      </div>

      <div className="eligible-folders">
        <div>
          <h3>Additional eligible folder</h3>
          <p>This draft illustrates the control surface. It does not grant access or change compiled scan roots.</p>
        </div>
        {folder ? (
          <div className="eligible-folder-row">
            <code>{folder}</code>
            <button type="button" className="button secondary" aria-label="Remove eligible folder" onClick={() => { setFolder(null); setMessage(""); }}>Remove</button>
          </div>
        ) : (
          <p className="empty-folder">No additional folder in this draft.</p>
        )}
      </div>

      <div className="automation-footer">
        <p><strong>Not connected to Guardian.</strong> Schedule and folder choices stay in this window until a separately reviewed configuration protocol exists.</p>
        <button type="button" className="button primary" onClick={() => setMessage(`Automation prototype saved for this session. Next scheduled scan: ${schedule}. Guardian configuration is unchanged.`)}>
          Save automation prototype
        </button>
      </div>
      <p className="form-message" role="status" aria-live="polite">{message}</p>
    </section>
  );
}

/** Mirrors what a valid entry will actually be stored as, in the wire unit. */
function storedBytesNote(gigabytes: string): string | null {
  const bytes = gigabytesToBytes(gigabytes);
  return bytes ? `Exactly ${bytes} bytes (${formatBytes(bytes)}).` : null;
}

function storedShareNote(percent: string): string | null {
  const points = percentToBasisPoints(percent);
  return points === null ? null : `Stored as ${points.toLocaleString()} basis points.`;
}

function Field({
  id,
  label,
  hint,
  suffix,
  value,
  error,
  mirror,
  onChange,
}: {
  id: string;
  label: string;
  hint: string;
  suffix: string;
  value: string;
  error?: string;
  mirror?: string | null;
  onChange: (value: string) => void;
}) {
  const describedBy = `${id}-hint${error ? ` ${id}-error` : ""}`;
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <div className="field-input">
        <input
          id={id}
          value={value}
          inputMode="decimal"
          aria-describedby={describedBy}
          aria-invalid={error ? true : undefined}
          onChange={(event) => onChange(event.target.value)}
        />
        <span aria-hidden="true">{suffix}</span>
      </div>
      <p className="field-hint" id={`${id}-hint`}>
        {hint}
        {mirror ? ` ${mirror}` : ""}
      </p>
      {error && (
        <p className="field-error" id={`${id}-error`}>
          {error}
        </p>
      )}
    </div>
  );
}

export default Settings;
