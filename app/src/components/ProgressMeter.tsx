/** Semantic progress with a text value, so colour is never the only cue. */
function ProgressMeter({
  value,
  label,
  terminal,
}: {
  value: number;
  label: string;
  terminal?: boolean;
}) {
  const clamped = Math.min(100, Math.max(0, Math.round(value)));
  return (
    <div className={terminal ? "meter terminal" : "meter"}>
      <div
        role="progressbar"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={clamped}
        aria-valuetext={`${clamped}%`}
      >
        <i style={{ width: `${clamped}%` }} />
      </div>
      <span className="meter-value">{clamped}%</span>
    </div>
  );
}

export default ProgressMeter;
