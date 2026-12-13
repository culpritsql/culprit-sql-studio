import type { RangeInputs } from "../../lib/archive-reads";
import { t } from "../../lib/i18n";

type RangeProps = {
  value: RangeInputs;
  onChange: (range: RangeInputs) => void;
  acquisition?: boolean;
};

export function ArchiveRange({ value, onChange, acquisition = false }: RangeProps) {
  return (
    <div className="archive-time-range">
      <label className="field">
        {acquisition ? t("ui.archives.acquired_from") : t("ui.window.from")}
        <input type="datetime-local" value={value.from} onChange={(event) => onChange({ ...value, from: event.target.value })} />
      </label>
      <label className="field">
        {acquisition ? t("ui.archives.acquired_until") : t("ui.window.until")}
        <input type="datetime-local" value={value.until} onChange={(event) => onChange({ ...value, until: event.target.value })} />
      </label>
    </div>
  );
}
