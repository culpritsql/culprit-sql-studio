//! Portable pressure identities and translated labels share one projection for retained and live readings.
use super::DetachedLabels;
use crate::i18n::Message;
use crate::resources::{FileIo, Pressure, Signal, signal_id};
use crate::waits::SignalScope;
use crate::{MeasurementScope, REDACTED_PLACEHOLDER, SensitiveKind, StampLookup};

impl Pressure {
    /// Enumerate untrusted identities before a workspace stamps the snapshot.
    pub fn visit_sensitive(&self, visit: &mut dyn FnMut(SensitiveKind, &str)) {
        if let Some(transaction) = &self.oldest_transaction {
            visit(transaction.holder.sensitive_kind(), &transaction.session);
            if let Some(database) = &transaction.database {
                visit(SensitiveKind::DatabaseName, database);
            }
        }
        for signal in &self.signals {
            if !signal_id::is_declared(&signal.key) {
                visit(SensitiveKind::MetricName, &signal.key);
            }
        }
        for file in &self.files {
            file.visit_sensitive(visit);
        }
        for replica in &self.replicas {
            visit(SensitiveKind::Replica, &replica.name);
            if let Some(database) = &replica.database {
                visit(SensitiveKind::DatabaseName, database);
            }
        }
    }

    /// Share the same database and file ordinals with native evidence attached to these readings.
    /// The caller still applies its native status vocabulary and health explanations.
    pub fn redact_labels<'a, 's>(
        &mut self,
        selected: &'a str,
        lookup: &'a StampLookup<'s>,
        scoped_label: impl Fn(&str, SignalScope) -> Option<Message>,
    ) -> PressureLabels<'a, 's> {
        let mut labels = PressureLabels { selected, lookup, detached: DetachedLabels::default() };
        if let Some(transaction) = &mut self.oldest_transaction {
            transaction.program = None;
            transaction.session = labels.distinct(transaction.holder.sensitive_kind(), &transaction.session);
            labels.database(&mut transaction.database);
        }
        for signal in &mut self.signals {
            signal.redact_label(lookup, &scoped_label);
        }
        for file in &mut self.files {
            labels.file(file);
        }
        for replica in &mut self.replicas {
            replica.name = labels.distinct(SensitiveKind::Replica, &replica.name);
            labels.database(&mut replica.database);
        }
        labels
    }
}

impl Signal {
    /// Rebuild the displayed label from a sanitized catalog message. Only the
    /// admitted profile may supply a native server-scope label.
    pub fn redact_label(
        &mut self,
        lookup: &StampLookup<'_>,
        scoped_label: impl FnOnce(&str, SignalScope) -> Option<Message>,
    ) {
        if !signal_id::is_declared(&self.key) {
            self.key = lookup.mask(SensitiveKind::MetricName, &self.key);
        }
        // Older reports stored the scope selector as free text. Only the admitted
        // profile may rebuild it from the measurement, including server vs instance.
        if self.measurement_scope == Some(MeasurementScope::Server)
            && let Some(message) = scoped_label(&self.key, self.scope)
        {
            self.label_message = message;
        } else {
            super::redact_message_with(&mut self.label_message, &mut |_, _| REDACTED_PLACEHOLDER.to_owned());
        }
        if self.label_message.is_translatable() {
            self.label = self.label_message.render();
        } else {
            if !self.label.is_empty() {
                self.label = "…".into();
            }
            self.label_message = self.label.clone().into();
        }
    }
}

/// Keep foreign databases apart from the selected database and from one another.
/// With no workspace key, report-local row numbers keep distinct log files from
/// being combined. They are never custody keys or evidence of cross-scan equality.
pub struct PressureLabels<'a, 's> {
    selected: &'a str,
    lookup: &'a StampLookup<'s>,
    detached: DetachedLabels,
}

impl PressureLabels<'_, '_> {
    pub fn distinct(&mut self, kind: SensitiveKind, label: &str) -> String {
        if kind == SensitiveKind::DatabaseName && label.eq_ignore_ascii_case(self.selected) {
            return self.lookup.mask(kind, self.selected);
        }
        self.detached.distinct(kind, label, self.lookup)
    }

    fn database(&mut self, label: &mut Option<String>) {
        if let Some(name) = label {
            *name = self.distinct(SensitiveKind::DatabaseName, name);
        }
    }

    fn file(&mut self, file: &mut FileIo) {
        file.redact_labels(self.selected, |kind, raw| {
            if kind == SensitiveKind::FilePath || (kind == SensitiveKind::DatabaseName && raw == self.selected) {
                self.lookup.mask(kind, raw)
            } else {
                self.distinct(kind, raw)
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{Pressure, SensitiveKind};
    use crate::{RedactionStamps, RedactionToken};

    #[test]
    fn attached_evidence_shares_the_selected_database_token_and_distinguishes_foreign_names() {
        let kind = SensitiveKind::DatabaseName;
        let token = RedactionToken::parse(&format!("redacted-{}", "a".repeat(64))).unwrap();
        let stamps = RedactionStamps::from_entries([((kind, "Selected".into()), token.clone())].into());
        let lookup = stamps.lookup();
        let mut labels = Pressure::default().redact_labels("Selected", &lookup, |_, _| None);
        assert_eq!(labels.distinct(kind, "SELECTED"), token.as_str());
        let first = labels.distinct(kind, "foreign");
        assert_ne!(first, token.as_str());
        assert_ne!(first, labels.distinct(kind, "other"));
        assert_eq!(first, labels.distinct(kind, "foreign"));
    }
}
