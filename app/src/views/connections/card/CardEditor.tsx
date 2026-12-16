import type { KeyboardEvent, ReactNode } from "react";

/**
 * A small editor in the card's footer (rename, password, query log, remove), in place of its tools so nothing
 * reflows around it. Escape closes it; keys typed in it never reach the view's shortcuts.
 */
export function CardEditor({ label, error, onEscape, children }: { label: string; error: string | null; onEscape: () => void; children: ReactNode }) {
  const keys = (event: KeyboardEvent) => {
    event.stopPropagation();
    if (event.key === "Escape") {
      event.preventDefault();
      onEscape();
    }
  };
  return (
    <div className="conn-settings-editor conn-card-editor" role="group" aria-label={label} onKeyDown={keys}>
      {children}
      {error && <span className="conn-card-error" role="alert">{error}</span>}
    </div>
  );
}
