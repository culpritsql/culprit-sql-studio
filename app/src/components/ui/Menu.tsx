import { createContext, useContext, useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import "./menu.css";

const MenuClose = createContext<() => void>(() => {});

const ITEMS = '[role="menuitem"]:not(:disabled), [role="menuitemradio"]:not(:disabled)';

/**
 * A button that opens a short menu beside it ("Copy ▾", "⋯", a workspace switcher). Arrow keys, Home and End move
 * between items; Escape or a click elsewhere closes it and focus returns to the button; Tab closes it and moves on.
 * Choosing an item closes it. Keys pressed inside never reach the view's single-key shortcuts.
 *
 * `label` names the menu, and the button too unless `nameFromContent` (a button whose visible text is its name).
 */
export function Menu({
  label, title, trigger, triggerClassName, className, align = "start", placement = "below", nameFromContent = false, children,
}: {
  label: string;
  title?: string;
  trigger: ReactNode;
  triggerClassName?: string;
  className?: string;
  align?: "start" | "end" | "stretch";
  placement?: "below" | "above";
  nameFromContent?: boolean;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const anchor = useRef<HTMLSpanElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const id = useId();
  const close = (refocus: boolean) => {
    setOpen(false);
    if (refocus) button.current?.focus();
  };

  useEffect(() => {
    if (!open) return;
    const away = (event: MouseEvent) => {
      if (!anchor.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener("mousedown", away);
    // The checked item, or the first one, takes focus so the arrows work at once.
    const items = [...(panel.current?.querySelectorAll<HTMLElement>(ITEMS) ?? [])];
    (items.find((item) => item.getAttribute("aria-checked") === "true") ?? items[0])?.focus();
    return () => document.removeEventListener("mousedown", away);
  }, [open]);

  const onKeyDown = (event: KeyboardEvent) => {
    if (!open) {
      if (event.key === "ArrowDown" && event.target === button.current) {
        event.preventDefault();
        event.stopPropagation();
        setOpen(true);
      }
      return;
    }
    event.stopPropagation();
    if (event.key === "Escape") {
      event.preventDefault();
      close(true);
      return;
    }
    if (event.key === "Tab") {
      close(false);
      return;
    }
    const items = [...(panel.current?.querySelectorAll<HTMLElement>(ITEMS) ?? [])];
    const at = items.indexOf(document.activeElement as HTMLElement);
    const next = { ArrowDown: at + 1, ArrowUp: at < 0 ? -1 : at - 1, Home: 0, End: -1 }[event.key];
    if (next === undefined || items.length === 0) return;
    event.preventDefault();
    items[(next + items.length) % items.length]?.focus();
  };

  return (
    <span ref={anchor} className={`ui-menu-anchor ui-menu-anchor-${align}`} onKeyDown={onKeyDown}>
      <button ref={button} type="button" className={triggerClassName} aria-label={nameFromContent ? undefined : label} title={title}
        aria-haspopup="menu" aria-expanded={open} aria-controls={open ? id : undefined} onClick={() => setOpen((value) => !value)}>
        {trigger}
      </button>
      {open && (
        <div ref={panel} id={id} role="menu" aria-label={label}
          className={`ui-menu ui-menu-${align} ui-menu-${placement}${className ? ` ${className}` : ""}`}>
          <MenuClose.Provider value={() => close(true)}>{children}</MenuClose.Provider>
        </div>
      )}
    </span>
  );
}

/** One choice. `checked` makes it a radio item (the current one of several); `tone="danger"` marks a destructive one. */
export function MenuItem({ icon, hint, checked, tone, disabled, onSelect, children }: {
  icon?: ReactNode;
  /** A short line under the label. */
  hint?: ReactNode;
  checked?: boolean;
  tone?: "danger";
  disabled?: boolean;
  onSelect: () => void;
  children: ReactNode;
}) {
  const close = useContext(MenuClose);
  const classes = ["ui-menu-item", checked ? "ui-menu-item-checked" : "", tone ? `ui-menu-item-${tone}` : ""].filter(Boolean).join(" ");
  const select = () => { close(); onSelect(); };
  const content = (
    <>
      {icon && <span className="ui-menu-icon" aria-hidden>{icon}</span>}
      <span className="ui-menu-text">
        <span className="ui-menu-label">{children}</span>
        {hint && <span className="ui-menu-hint">{hint}</span>}
      </span>
    </>
  );
  return checked === undefined
    ? <button type="button" role="menuitem" tabIndex={-1} disabled={disabled} className={classes} onClick={select}>{content}</button>
    : <button type="button" role="menuitemradio" aria-checked={checked} tabIndex={-1} disabled={disabled} className={classes} onClick={select}>{content}</button>;
}

/** A labelled run of items ("Connections", "Archives"). */
export function MenuGroup({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div role="group" aria-label={label} className="ui-menu-group">
      <div className="ui-menu-group-label" aria-hidden>{label}</div>
      {children}
    </div>
  );
}

export function MenuSeparator() {
  return <div role="separator" className="ui-menu-separator" />;
}
