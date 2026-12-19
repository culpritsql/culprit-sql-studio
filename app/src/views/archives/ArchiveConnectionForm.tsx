import { Archive, Database, FolderOpen, type LucideIcon } from "lucide-react";
import { Fragment, useLayoutEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import type { WarehouseConnectionInfo } from "../../gen/WarehouseConnectionInfo";
import { errorMessage } from "../../lib/api";
import { archiveConnectionInput, type ArchiveField, type ArchiveForms } from "../../lib/archive-connection";
import type { ArchiveManagerLoader } from "../../lib/archive-reads";
import { key, t } from "../../lib/i18n";

interface Props {
  client: ArchiveManagerLoader;
  forms: ArchiveForms;
  onSaved: (value: WarehouseConnectionInfo) => void;
  onCancel: () => void;
}

export function ArchiveConnectionForm({ client, forms, onSaved, onCancel }: Props) {
  const [store, setStore] = useState(forms.store.first);
  const [recovery, setRecovery] = useState(forms.recovery.first);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const pending = useRef<AbortController | null>(null);
  useLayoutEffect(() => () => pending.current?.abort(), []);

  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending.current) return;
    const owner = new AbortController();
    pending.current = owner;
    setBusy(true);
    setError(null);
    try {
      const form = event.currentTarget;
      const input = archiveConnectionInput(new FormData(form), store, recovery);
      const password = form.querySelector<HTMLInputElement>('input[type="password"]');
      if (password) password.value = "";
      const api = await client(owner.signal);
      owner.signal.throwIfAborted();
      const saved = await api.addWarehouseConnection(input);
      if (!owner.signal.aborted) onSaved(saved);
    } catch (failure) {
      if (!owner.signal.aborted) setError(errorMessage(failure).message);
    } finally {
      pending.current = null;
      if (!owner.signal.aborted) setBusy(false);
    }
  }

  return (
    <form className="archive-form" aria-labelledby="archive-setup-title" onSubmit={save}
      onKeyDown={(event) => {
        if (event.key === "Escape" && !busy) {
          event.stopPropagation();
          onCancel();
        }
      }}>
      <h1 id="archive-setup-title">{t("ui.archives.add")}</h1>
      <Section title={t("ui.archives.form_identity")} hint={t("ui.archives.form_identity_hint")} icon={Archive} busy={busy}>
        <Field name="name" label={key("ui.connection_card.name")} autoFocus wide />
        <Field name="pipeline" label={key("ui.archives.pipeline")} />
        <Field name="shard" label={key("ui.archives.shard")} />
      </Section>
      <Section title={t("ui.archives.form_warehouse")} hint={t("ui.archives.form_warehouse_hint")} icon={Database} busy={busy}>
        <AdapterFields label={t("ui.archives.warehouse")} entries={forms.store.choices} selected={store} choose={setStore} />
      </Section>
      <Section title={t("ui.archives.form_originals")} hint={t("ui.archives.form_originals_hint")} icon={FolderOpen} busy={busy}>
        <AdapterFields label={t("ui.archives.recovery")} entries={forms.recovery.choices} selected={recovery} choose={setRecovery} />
      </Section>
      <footer className="archive-form-footer">
        {error && <p role="alert">{error}</p>}
        <div className="actions">
          <button className="btn" type="button" disabled={busy} onClick={onCancel}>{t("ui.common.cancel")}</button>
          <button className="btn primary" type="submit" disabled={busy} aria-busy={busy}>{t("ui.common.save")}</button>
        </div>
      </footer>
    </form>
  );
}

function Section({ title, hint, icon: Icon, busy, children }: {
  title: string; hint: string; icon: LucideIcon; busy: boolean; children: ReactNode;
}) {
  return <fieldset disabled={busy}>
    <legend><Icon size={16} aria-hidden />{title}</legend>
    <p className="archive-section-hint">{hint}</p>
    <div className="archive-fields">{children}</div>
  </fieldset>;
}

function AdapterFields<T extends { kind: string; label: string; fields: readonly ArchiveField[] }>({
  label, entries, selected, choose,
}: { label: string; entries: readonly T[]; selected: T; choose: (entry: T) => void }) {
  return <>
    <label className="field">{label}
      <select value={selected.kind} onChange={(event) => {
        const choice = entries.find((entry) => entry.kind === event.target.value);
        if (choice) choose(choice);
      }}>
        {entries.map((entry) => <option key={entry.kind} value={entry.kind}>{t(entry.label)}</option>)}
      </select>
    </label>
    {/* A new adapter starts with its own fields, including fresh credential controls. */}
    <Fragment key={selected.kind}>
      {selected.fields.map((field) => <Field key={field.name} {...field} />)}
    </Fragment>
  </>;
}

function Field({ name, label, initial, optional, type = "text", wide, hint, autoFocus }: ArchiveField & { autoFocus?: boolean }) {
  return <>
    {hint && <p className="archive-auth-hint">{t(hint)}</p>}
    <label className={wide ? "field wide" : "field"}>{t(label)}
      <input type={type} name={name} defaultValue={initial} required={!optional}
        autoFocus={autoFocus} autoComplete={type === "password" ? "new-password" : "off"} />
    </label>
  </>;
}
