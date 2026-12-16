import type { ReactNode } from "react";
import "./state-panel.css";

/**
 * A view's whole state when there is nothing else to show: needs a password, couldn't scan, nothing yet. An icon,
 * a title, one or two sentences, the actions, and anything further (an error's full text) folded below.
 */
export function StatePanel({ icon, title, children, actions, details, tone }: {
  icon?: ReactNode;
  title: ReactNode;
  children?: ReactNode;
  actions?: ReactNode;
  details?: ReactNode;
  tone?: "error";
}) {
  return (
    <div className="state-panel-wrap">
      <section className={tone ? `state-panel ${tone}` : "state-panel"}>
        {icon && <div className="state-panel-icon" aria-hidden>{icon}</div>}
        <h2 className="state-panel-title">{title}</h2>
        {children && <div className="state-panel-body">{children}</div>}
        {actions && <div className="state-panel-actions">{actions}</div>}
        {details && <div className="state-panel-details">{details}</div>}
      </section>
    </div>
  );
}
