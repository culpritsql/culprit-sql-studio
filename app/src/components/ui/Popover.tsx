import { useEffect, useId, useRef, useState, type FocusEvent, type KeyboardEvent, type MouseEvent as ReactMouseEvent, type ReactNode } from "react";
import { useKeepInside } from "../../lib/keep-inside";
import "./popover.css";

const CONTROLS = "button:not(:disabled), select:not(:disabled), input:not(:disabled), [tabindex='0']";

/**
 * A button that opens a small panel of controls beside it (settings, filters). Escape or a click elsewhere closes it
 * and focus returns to the button; moving focus out of it closes it too. Keys pressed inside never reach the view's
 * single-key shortcuts. The button is named by what it shows; `label` names the panel.
 */
export function Popover({ label, trigger, triggerClassName, placement = "below", align = "start", children }: {
  label: string;
  trigger: ReactNode;
  triggerClassName?: string;
  placement?: "below" | "above";
  align?: "start" | "end";
  children: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const anchor = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const id = useId();
  useKeepInside(panel, open);

  useEffect(() => {
    if (!open) return;
    panel.current?.querySelector<HTMLElement>(CONTROLS)?.focus();
    const away = (event: MouseEvent) => {
      if (!anchor.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", away);
    return () => document.removeEventListener("mousedown", away);
  }, [open]);

  const onKeyDown = (event: KeyboardEvent) => {
    if (!open) return;
    event.stopPropagation();
    if (event.key === "Escape") {
      event.preventDefault();
      setOpen(false);
      button.current?.focus();
    }
  };
  // Only focus that lands outside closes it: WebKit doesn't focus a clicked button, so a click inside blurs to
  // nothing, and a click elsewhere is the document listener's to handle.
  const onBlur = (event: FocusEvent) => {
    const next = event.relatedTarget as Node | null;
    if (open && next && !anchor.current?.contains(next)) setOpen(false);
  };
  // Focus the control that was clicked, as other engines do, so Escape and Tab still work from it in WebKit.
  const onPanelMouseDown = (event: ReactMouseEvent) => {
    const control = (event.target as Element).closest("button");
    if (control && !control.disabled) {
      event.preventDefault();
      control.focus();
    }
  };

  return (
    <div ref={anchor} className="ui-popover" onKeyDown={onKeyDown} onBlur={onBlur}>
      <button ref={button} type="button" className={triggerClassName} aria-haspopup="dialog" aria-expanded={open}
        aria-controls={open ? id : undefined} onClick={() => setOpen((value) => !value)}>
        {trigger}
      </button>
      {open && (
        <div ref={panel} id={id} role="dialog" aria-label={label} onMouseDown={onPanelMouseDown}
          className={`ui-popover-panel ui-popover-${placement} ui-popover-${align}`}>
          {children}
        </div>
      )}
    </div>
  );
}
