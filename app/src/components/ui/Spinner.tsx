import "./spinner.css";

/** Work in progress, beside the words that say what is running. Decorative: the words carry the meaning. */
export function Spinner({ size = "sm" }: { size?: "sm" | "md" }) {
  return <span className={`ui-spinner ui-spinner-${size}`} aria-hidden />;
}
