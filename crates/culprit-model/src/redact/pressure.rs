//! What a shared copy says about storage, signals and replicas.
use crate::dialect::GrammarProfile;
use crate::i18n::Message;
#[cfg(feature = "native-profile")]
use crate::resources::Pressure;
use crate::resources::Signal;
use crate::waits::SignalScope;
use crate::{MeasurementScope, hide_secrets};

#[cfg(feature = "native-profile")]
impl Pressure {
    /// The caller applies its native status words and explanations.
    pub(super) fn redact_names(&mut self, selected: &str) {
        if let Some(transaction) = &mut self.oldest_transaction {
            hide_secrets(std::iter::once(&mut transaction.session).chain(&mut transaction.database));
            if let Some(program) = &mut transaction.program {
                program.hide_secrets();
            }
        }
        for file in self.files.iter_mut().chain(self.unlisted_files.iter_mut().map(|others| &mut others.total)) {
            file.share(selected);
        }
        for replica in &mut self.replicas {
            hide_secrets(std::iter::once(&mut replica.name).chain(&mut replica.database));
        }
    }
}

impl Signal {
    /// Rebuild the displayed label from a sanitized catalog message. Only the
    /// admitted profile may supply a native server-scope label.
    pub fn redact_label(
        &mut self,
        grammar: &GrammarProfile,
        scoped_label: impl FnOnce(&str, SignalScope) -> Option<Message>,
    ) {
        hide_secrets([&mut self.key]);
        // Older reports stored the scope selector as free text. Only the admitted
        // profile may rebuild it from the measurement, including server vs instance.
        if self.measurement_scope == Some(MeasurementScope::Server)
            && let Some(message) = scoped_label(&self.key, self.scope)
        {
            self.label_message = message;
        } else {
            self.label_message = self.label_message.shared(grammar).unwrap_or_else(|| "…".into());
        }
        self.label = self.label_message.render();
    }
}
