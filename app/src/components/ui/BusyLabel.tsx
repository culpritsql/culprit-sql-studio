import type { ReactNode } from "react";
import { Spinner } from "./Spinner";

/** A button's label while its work runs: a small spinner and the busy wording in place of the label. */
export function BusyLabel({ busy, label, busyLabel }: { busy: boolean; label: ReactNode; busyLabel: ReactNode }) {
  return busy ? <><Spinner />{busyLabel}</> : label;
}
