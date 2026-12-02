import type { ReactNode } from "react";

export function TableFact({ label, value, detail, warn, title }: { label: string; value: string; detail?: ReactNode; warn?: boolean; title?: string }) {
  return (
    <div className={`fact ${warn ? "warn" : ""}`} title={title}>
      <div className="l">{label}</div>
      <div className="v">{value}</div>
      {detail && <div className="d">{detail}</div>}
    </div>
  );
}

/** A row of a static table (role="table"): read, never focused or operated, unlike a grid's row. */
export function IoRow({ className, children }: { className?: string; children: ReactNode }) {
  return (
    // biome-ignore lint/a11y/useFocusableInteractive: a static table's row; only a grid's rows take focus
    <div className={className ? `io-row ${className}` : "io-row"} role="row">
      {children}
    </div>
  );
}

/** A column header of a static table. */
export function IoHeader({ children }: { children: ReactNode }) {
  return (
    // biome-ignore lint/a11y/useFocusableInteractive: a static table's column header; only a grid's headers take focus
    <span role="columnheader">{children}</span>
  );
}
