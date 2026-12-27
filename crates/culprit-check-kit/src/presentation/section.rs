//! A section of labels and values: what a reader may see of it, and what a brief answer shows of it.

use super::{mask::mask_localized_text, work_summary::append_entries_shown};
use culprit_model::{
    EngineId, GenericSection, SectionBody, SectionCell, SectionColumn, SectionEntry, SectionHeader, SectionProvenance,
    SectionReason, SectionSource, SectionTable, SectionValue, SourceId,
    disclosure::SqlDisclosure,
    hide_secrets,
    presentation::section::{Section, public_generic},
    redact::{is_valid_timestamp, public},
    without_secrets,
};
use serde_json::{Value, json};

/// How many entries of a section a terminal or an agent gets from one saved read.
pub const BRIEF_ENTRY_LIMIT: usize = 5;

/// A section with only its first entries, and how many it has. The original stays in the saved evidence.
fn brief(section: &GenericSection) -> (GenericSection, usize) {
    let mut shown = public_generic(section);
    shown.body.entries.truncate(BRIEF_ENTRY_LIMIT);
    (shown, section.body.entries.len())
}

/// The section for an agent, with how many entries it left out.
pub fn brief_json(section: &GenericSection) -> Value {
    let (shown, available) = brief(section);
    let mut value = json!(shown);
    value["entries"] = json!({"available": available, "presented": shown.body.entries.len()});
    value
}

/// The same for a terminal.
pub fn brief_text(section: &GenericSection) -> String {
    let (shown, available) = brief(section);
    let mut text = Section::Generic(&shown).text();
    append_entries_shown(&mut text, BRIEF_ENTRY_LIMIT, available);
    text
}

/// What a reader with this disclosure may see of a section.
#[derive(Clone, Copy)]
pub struct SectionMask<'a> {
    policy: SqlDisclosure,
    is_ours: &'a dyn Fn(&EngineId, &str) -> bool,
}

impl<'a> SectionMask<'a> {
    /// `is_ours` says whether a source is one that Culprit reads from this engine. Such a name is shown as it is.
    pub fn new(policy: SqlDisclosure, is_ours: &'a dyn Fn(&EngineId, &str) -> bool) -> Self {
        Self { policy, is_ours }
    }

    pub fn section(self, section: &mut GenericSection) {
        let GenericSection { header, body } = section;
        self.header(header);
        if self.policy.allows_original() {
            return;
        }
        hide_secrets([&mut header.id]);
        let SectionBody { summary, values, entries, tables, prose } = body;
        if let Some(summary) = summary {
            mask_localized_text(summary, self.policy);
        }
        for value in values {
            self.value(value);
        }
        for entry in entries {
            self.entry(entry);
        }
        for SectionTable { columns, rows } in tables {
            for SectionColumn { key, label } in columns {
                public(key);
                mask_localized_text(label, self.policy);
            }
            for cell in rows.iter_mut().flat_map(|row| row.values_mut()) {
                self.cell(cell);
            }
        }
        for line in prose {
            mask_localized_text(line, self.policy);
        }
    }

    pub fn header(self, header: &mut SectionHeader) {
        let SectionHeader { id, title, provenance, status, sources, observed_rows, unavailable_reasons, limitations } =
            header;
        public((id, status, observed_rows));
        let SectionProvenance { engine, scan_id, database, taken_at } = provenance;
        public((database, taken_at));
        if self.policy.allows_original() {
            return;
        }
        hide_secrets(scan_id);
        mask_localized_text(title, self.policy);
        for SectionSource { source, state } in sources {
            public(state);
            self.source(source, engine);
        }
        for SectionReason { source, message } in unavailable_reasons {
            self.source(source, engine);
            mask_localized_text(message, self.policy);
        }
        for limitation in limitations {
            mask_localized_text(limitation, self.policy);
        }
    }

    /// A source that isn't ours to name is shown without a password in it.
    pub fn source(self, source: &mut SourceId, owner: &EngineId) {
        if !(self.is_ours)(owner, source.as_str())
            && let Ok(shown) = SourceId::try_from(without_secrets(source.as_str()).into_owned())
        {
            *source = shown;
        }
    }

    pub fn entry(self, entry: &mut SectionEntry) {
        let SectionEntry { title, explanation, values, investigation, verification } = entry;
        mask_localized_text(title, self.policy);
        mask_localized_text(explanation, self.policy);
        for value in values {
            self.value(value);
        }
        for step in investigation.iter_mut().chain(verification) {
            mask_localized_text(step, self.policy);
        }
    }

    fn value(self, value: &mut SectionValue) {
        let SectionValue { key, label, cell } = value;
        public(key);
        mask_localized_text(label, self.policy);
        self.cell(cell);
    }

    fn cell(self, cell: &mut SectionCell) {
        if self.policy.allows_original() {
            return;
        }
        match cell {
            SectionCell::Missing => {}
            SectionCell::Text { text } => mask_localized_text(text, self.policy),
            SectionCell::Number { value, unit } => public((value, unit)),
            SectionCell::Counter { value: number } | SectionCell::Code { code: number } => public(number),
            SectionCell::Time { at } => public(at),
            SectionCell::LocalTime { at } => {
                if !is_valid_timestamp(at) {
                    *at = self.policy.opaque(at).to_owned();
                }
            }
            SectionCell::Name { value } => hide_secrets([value]),
        }
    }
}

#[cfg(test)]
mod tests;
