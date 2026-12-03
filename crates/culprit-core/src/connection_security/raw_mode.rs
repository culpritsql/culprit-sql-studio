use super::route::effective_raw_mode;
use super::{ConnectionSecurityMode, ConnectionSecuritySpec};
use crate::{ConnectionSpec, Error, Result, message};

impl ConnectionSecuritySpec {
    /// Resolve declared raw modes before applying an authentication or route default.
    pub fn resolve_raw_mode(&self, spec: &ConnectionSpec) -> Result<&ConnectionSecurityMode> {
        let mut selected = None;
        for (option, value) in self.raw_mode_options(spec) {
            let mode = self.raw_mode(value).ok_or_else(|| self.unknown_raw_mode(option))?;
            selected.get_or_insert(mode);
        }
        effective_raw_mode(self, spec, selected).ok_or_else(|| self.unknown_raw_mode(&self.mode_option))
    }

    fn unknown_raw_mode(&self, option: &str) -> Error {
        let modes = self.modes.iter().map(|mode| mode.value.as_str()).collect::<Vec<_>>().join(", ");
        Error::invalid(message!("core.connection_security.unknown_raw_mode", option = option))
            .with_hint(message!("core.connection_security.unknown_raw_mode_hint", modes = modes))
    }
}
