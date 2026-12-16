import { Archive } from "lucide-react";
import "./archive-mark.css";

/** Where a connection shows its engine, an archive shows this: the same square, never an engine's colours. */
export function ArchiveMark({ size = "sm" }: { size?: "sm" | "md" }) {
  return (
    <span className={`archive-mark archive-mark-${size}`} aria-hidden>
      <Archive size={size === "md" ? 15 : 13} />
    </span>
  );
}
