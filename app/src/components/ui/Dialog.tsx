import { X } from "lucide-react";
import { useEffect, useId, useRef, type FormEvent, type ReactNode, type RefObject } from "react";
import { createPortal } from "react-dom";
import { useFocusTrap } from "../../lib/focus";
import { t } from "../../lib/i18n";
import "./dialog.css";

/**
 * Every modal in the app: one backdrop, a title at the heading size with an optional line under it, always an ✕, the
 * content, and a footer whose buttons share one size. Escape, the ✕ and a click on the backdrop all close it (unless
 * `closeDisabled`, while something is being saved); focus stays inside and returns where it was.
 *
 * `placement` centres it or makes it a full-height sheet at the end edge, beside what it inspects. `layout` either pads
 * and scrolls the content, or hands it the whole area under the title (tabs above a region that scrolls on its own).
 * `onSubmit` makes the dialog a form, so Enter in a field submits it.
 */
export function Dialog({
  title, subtitle, icon, size = "md", placement = "center", layout = "scroll", tone, role = "dialog", onClose,
  closeDisabled = false, closeLabel, initialFocus, footer, footerStart, onSubmit, onKeyDown, headerExtra, className,
  children,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  icon?: ReactNode;
  size?: "sm" | "md" | "lg" | "xl";
  placement?: "center" | "side";
  layout?: "scroll" | "fill";
  tone?: "danger" | "caution";
  role?: "dialog" | "alertdialog";
  onClose: () => void;
  closeDisabled?: boolean;
  closeLabel?: string;
  /** What takes focus when the dialog opens; the ✕ when not given. */
  initialFocus?: RefObject<HTMLElement | null>;
  /** The footer's closing actions, at its end (Cancel, Save). */
  footer?: ReactNode;
  /** A leading footer action, at its start (Test connection). */
  footerStart?: ReactNode;
  onSubmit?: (event: FormEvent<HTMLFormElement>) => void;
  /** Keys the dialog's own content handles (after Escape, which always closes). */
  onKeyDown?: (event: React.KeyboardEvent<HTMLElement>) => void;
  /** Sits beside the title, before the ✕ (a status tag). */
  headerExtra?: ReactNode;
  className?: string;
  children?: ReactNode;
}) {
  const root = useRef<HTMLElement>(null);
  const close = useRef<HTMLButtonElement>(null);
  const titleId = useId();
  const subtitleId = useId();
  const tryClose = () => { if (!closeDisabled) onClose(); };
  useFocusTrap(root, true, tryClose);
  // Focus once, when the dialog opens; later renders keep whatever the person moved to. A passive effect after the
  // trap's, so the trap has noted where focus was (the button that opened this) and gives it back on close.
  const opening = useRef(initialFocus);
  useEffect(() => {
    (opening.current?.current ?? close.current)?.focus();
  }, []);

  const classes = ["ui-dialog", `ui-dialog-${size}`, `ui-dialog-${placement}`, tone ? `ui-dialog-${tone}` : "", className ?? ""]
    .filter(Boolean)
    .join(" ");
  const keys = (event: React.KeyboardEvent<HTMLElement>) => {
    // Single-key shortcuts of the view behind never see what is typed here.
    event.stopPropagation();
    if (event.key === "Escape") {
      event.preventDefault();
      tryClose();
      return;
    }
    onKeyDown?.(event);
  };
  const content = (
    <>
      <header className="ui-dialog-head">
        {icon && <span className="ui-dialog-icon" aria-hidden>{icon}</span>}
        <div className="ui-dialog-titles">
          <h2 id={titleId}>{title}</h2>
          {subtitle && <p id={subtitleId}>{subtitle}</p>}
        </div>
        {headerExtra}
        <button ref={close} type="button" className="ui-dialog-close" disabled={closeDisabled}
          aria-label={closeLabel ?? t("ui.common.close")} title={closeLabel ?? t("ui.common.close")} onClick={tryClose}>
          <X size={16} aria-hidden />
        </button>
      </header>
      <div className={`ui-dialog-body ui-dialog-body-${layout}`}>{children}</div>
      {(footer || footerStart) && (
        <footer className="ui-dialog-foot">
          {footerStart && <div className="ui-dialog-foot-start">{footerStart}</div>}
          {footer}
        </footer>
      )}
    </>
  );
  const shared = {
    className: classes,
    role,
    "aria-modal": true as const,
    "aria-labelledby": titleId,
    "aria-describedby": subtitle ? subtitleId : undefined,
    tabIndex: -1,
    onKeyDown: keys,
  };
  return createPortal(
    <div className={`ui-dialog-backdrop ui-dialog-backdrop-${placement}`} onMouseDown={(event) => { if (event.target === event.currentTarget) tryClose(); }}>
      {onSubmit
        ? <form ref={root as RefObject<HTMLFormElement | null>} {...shared} onSubmit={(event) => { event.preventDefault(); onSubmit(event); }}>{content}</form>
        : <section ref={root as RefObject<HTMLElement | null>} {...shared}>{content}</section>}
    </div>,
    document.body,
  );
}
