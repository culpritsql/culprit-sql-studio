import { Copy } from "lucide-react";
import { copyAndTell } from "../../lib/clipboard";
import { t } from "../../lib/i18n";
import "./id.css";

/**
 * An identifier people may need (to paste into the CLI or a ticket) but never read: a small chip that copies it.
 * The full value is in the tooltip; the chip shows `label`, or the value cut to fit.
 */
export function Id({ value, label, className }: { value: string; label?: string; className?: string }) {
  return (
    <button
      type="button"
      className={className ? `id-chip ${className}` : "id-chip"}
      title={t("ui.common.copy_id_title", { id: value })}
      aria-label={t("ui.common.copy_id_title", { id: value })}
      onClick={(event) => {
        event.stopPropagation();
        void copyAndTell(value, t("ui.common.copied"));
      }}
    >
      <span className="id-chip-text">{label ?? value}</span>
      <Copy size={11} aria-hidden />
    </button>
  );
}
