import type { ReactNode } from "react";
import "./tag-details.css";

/**
 * A property worth knowing, said as a tag beside a heading; the tag opens its details in a card on the next line.
 * Closed by default, so a header carries only the words.
 */
export function TagDetails({ label, title, children }: { label: string; title: string; children: ReactNode }) {
  return (
    <details className="tag-details">
      <summary className="tag" title={title}>{label}</summary>
      <div className="tag-details-body" role="group" aria-label={title}>
        <h4 className="tag-details-title">{title}</h4>
        {children}
      </div>
    </details>
  );
}
