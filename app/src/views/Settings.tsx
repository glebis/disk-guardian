import { useEffect, useState, type FormEvent } from "react";
import DegradedBanner from "../components/DegradedBanner";
import { asGuardianError, useGuardianClient, useGuardianResource } from "../guardian";
import { bytesToGigabytes, formatBasisPoints, formatBytes, gigabytesToBytes, parseBytes } from "../guardian/format";
import type { GuardianClientError, MonitoringPolicy } from "../guardian/types";

interface FormState {
  warningGb: string;
  criticalGb: string;
  warningBasisPoints: string;
  criticalBasisPoints: string;
}

function toForm(policy: MonitoringPolicy): FormState {
  return {
    warningGb: bytesToGigabytes(policy.warningBytes),
    criticalGb: bytesToGigabytes(policy.criticalBytes),
    warningBasisPoints: String(policy.warningBasisPoints),
    criticalBasisPoints: String(policy.criticalBasisPoints),
  };
}

function validate(form: FormState): { errors: Partial<Record<keyof FormState, string>>; policy?: MonitoringPolicy } {
  const errors: Partial<Record<keyof FormState, string>> = {};
  const warningBytes = gigabytesToBytes(form.warningGb);
  const criticalBytes = gigabytesToBytes(form.criticalGb);
  if (warningBytes === null) errors.warningGb = "Enter a size in GB, for example 50 or 50.5.";
  if (criticalBytes === null) errors.criticalGb = "Enter a size in GB, for example 20.";

  const warningBp = Number(form.warningBasisPoints);
  const criticalBp = Number(form.criticalBasisPoints);
  if (!/^\d+$/.test(form.warningBasisPoints.trim()) || warningBp > 10000)
    errors.warningBasisPoints = "Enter whole basis points between 0 and 10000.";
  if (!/^\d+$/.test(form.criticalBasisPoints.trim()) || criticalBp > 10000)
    errors.criticalBasisPoints = "Enter whole basis points between 0 and 10000.";

  if (!errors.warningGb && !errors.criticalGb && parseBytes(criticalBytes!) > parseBytes(warningBytes!))
    errors.criticalGb = "The critical size must not exceed the warning size.";
  if (!errors.warningBasisPoints && !errors.criticalBasisPoints && criticalBp > warningBp)
    errors.criticalBasisPoints = "The critical share must not exceed the warning share.";

  if (Object.keys(errors).length > 0) return { errors };
  return {
    errors,
    policy: {
      warningBytes: warningBytes!,
      criticalBytes: criticalBytes!,
      warningBasisPoints: warningBp,
      criticalBasisPoints: criticalBp,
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

  return (
    <>
      <section className="page-heading">
        <div>
          <h1>Quiet until it matters</h1>
          <p className="page-context">Guardian preferences, stored on this Mac only.</p>
        </div>
      </section>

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
              exact={gigabytesToBytes(form.warningGb)}
            />
            <Field
              id="criticalGb"
              label="Critical size"
              hint="Escalate at this size."
              suffix="GB"
              value={form.criticalGb}
              error={errors.criticalGb}
              onChange={(value) => update("criticalGb", value)}
              exact={gigabytesToBytes(form.criticalGb)}
            />
            <Field
              id="warningBasisPoints"
              label="Warning share"
              hint={`Basis points of the volume. ${formatBasisPoints(Number(form.warningBasisPoints) || 0)} of capacity.`}
              suffix="bp"
              value={form.warningBasisPoints}
              error={errors.warningBasisPoints}
              onChange={(value) => update("warningBasisPoints", value)}
            />
            <Field
              id="criticalBasisPoints"
              label="Critical share"
              hint={`Basis points of the volume. ${formatBasisPoints(Number(form.criticalBasisPoints) || 0)} of capacity.`}
              suffix="bp"
              value={form.criticalBasisPoints}
              error={errors.criticalBasisPoints}
              onChange={(value) => update("criticalBasisPoints", value)}
            />
          </div>

          <div className="form-actions">
            <button className="button primary" type="submit" disabled={saving || revision === null}>
              {saving ? "Saving…" : "Save thresholds"}
            </button>
            <span className="revision-note">
              Compare-and-swap against revision {revision ?? "unknown"}.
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
            <p>No cleanup capability is installed or selectable.</p>
          </div>
          <output>Unavailable</output>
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

function Field({
  id,
  label,
  hint,
  suffix,
  value,
  error,
  exact,
  onChange,
}: {
  id: string;
  label: string;
  hint: string;
  suffix: string;
  value: string;
  error?: string;
  exact?: string | null;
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
        {exact ? ` Exactly ${exact} bytes (${formatBytes(exact)}).` : ""}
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
