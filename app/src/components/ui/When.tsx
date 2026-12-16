import type { ReactNode } from "react";
import { moment, readBetween, when } from "../../lib/format";
import { t } from "../../lib/i18n";
import type { Args } from "../../lib/message-format";

type Iso = string | null | undefined;

/** A moment as people read it ("today 8:45 PM", "Dec 13"), the full date and time on hover. Nothing when unknown. */
export function When({ at, className }: { at: Iso; className?: string }) {
  const moment = when(at);
  if (!moment.short) return null;
  return (
    <time className={className} dateTime={at ?? undefined} title={moment.full}>
      {moment.short}
    </time>
  );
}

/**
 * A whole message with readable times in it ("Observed today 8:45 PM."), the exact recorded values (to the
 * nanosecond) on hover. `times` are the message's time arguments as recorded; `args` are the others.
 */
export function TimedText({ message, times, args }: { message: string; times: Record<string, Iso>; args?: Args }) {
  const readable = Object.fromEntries(Object.entries(times).map(([name, at]) => [name, moment(at)]));
  return <Exact values={Object.values(times)}>{t(message, { ...args, ...readable })}</Exact>;
}

/** "Read between Dec 13, 8:45 PM and 8:46 PM.", the exact bounds on hover. */
export function ReadPeriod({ from, until }: { from: Iso; until: Iso }) {
  return <Exact values={[from, until]}>{readBetween(from, until)}</Exact>;
}

function Exact({ values, children }: { values: Iso[]; children: ReactNode }) {
  const exact = values.filter((value): value is string => typeof value === "string" && value.length > 0).join(" – ");
  return <span title={exact || undefined}>{children}</span>;
}
