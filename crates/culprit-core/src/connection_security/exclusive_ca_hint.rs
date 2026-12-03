use super::ConnectionSecuritySpec;

impl ConnectionSecuritySpec {
    /// Explain an exclusive trust set supplied to a native certificate verifier.
    pub fn exclusive_ca_hint(
        &self,
        spec: &crate::ConnectionSpec,
        verifier_ca_key: Option<&str>,
    ) -> Option<crate::i18n::Message> {
        let key = verifier_ca_key.filter(|_| self.ca_is_exclusive)?;
        let (stored_key, _) = spec.option_entry(key)?;
        Some(if spec.bundled_rds_ca_options.contains(stored_key) {
            crate::message!("core.connection_security.exclusive_rds_ca_hint")
        } else {
            crate::message!("core.connection_security.exclusive_ca_file_hint")
        })
    }
}
