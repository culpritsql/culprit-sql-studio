import type { ReactNode } from "react";
import type { NativeIdentity } from "../gen/NativeIdentity";
import type { NativeValue as NativeProperty } from "../gen/NativeValue";
import { contextPreview } from "../lib/context-preview";
import { t } from "../lib/i18n";
import { Id } from "./ui/Id";
import { When } from "./ui/When";

export function nativeTextPreview(value: string, limit: number): string {
  return contextPreview(value.replace(/\p{Cc}/gu, " "), limit).text;
}

export function NativeValue({ label, value }: { label: string; value: ReactNode }) {
  return <div><dt>{label}</dt><dd>{value ?? t("ui.memory_failures.not_reported")}</dd></div>;
}

/** A recorded UTC instant as a readable time, the exact value on hover; "not reported" when absent. */
export function NativeTime({ label, at }: { label: string; at: string | null | undefined }) {
  return <NativeValue label={label} value={at ? <When at={at} /> : null} />;
}

export function NativeReference({ identity }: { identity: NativeIdentity }) {
  return <><Id value={identity.original ?? identity.id} /><NativeProperties properties={identity.qualifiers} /></>;
}

/** A value that somebody may not see has a number in its place, which is the same wherever this answer has the value. */
const written = (property: NativeProperty) => typeof property === "string" ? property : property.original;

export function NativeProperties({ properties }: { properties: Record<string, NativeProperty> }) {
  const entries = Object.entries(properties);
  return entries.length > 0 && <details>
    <summary>{t("ui.memory_participants.native_properties")}</summary>
    <dl>{entries.map(([name, value]) => <div key={name}><dt><code>{name}</code></dt><dd><code>{written(value)}</code></dd></div>)}</dl>
  </details>;
}
