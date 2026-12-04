use super::route::effective_raw_mode;
use super::{ConnectionSecurityMode, ConnectionSecuritySpec};
use crate::{ConnectionSpec, Error, Result, message};

/// Resolve declared raw modes before applying an authentication or route default.
pub(super) fn resolve_raw_mode<'a>(
    descriptor: &'a ConnectionSecuritySpec,
    spec: &ConnectionSpec,
) -> Result<&'a ConnectionSecurityMode> {
    let mut selected = None;
    for (option, value) in descriptor.raw_mode_options(&spec.options) {
        let mode = descriptor.raw_mode(value).ok_or_else(|| unknown_raw_mode(descriptor, option))?;
        selected.get_or_insert(mode);
    }
    effective_raw_mode(descriptor, spec, selected).ok_or_else(|| unknown_raw_mode(descriptor, &descriptor.mode_option))
}

fn unknown_raw_mode(descriptor: &ConnectionSecuritySpec, option: &str) -> Error {
    let modes = descriptor.modes.iter().map(|mode| mode.value.as_str()).collect::<Vec<_>>().join(", ");
    Error::invalid(message!("core.connection_security.unknown_raw_mode", option = option))
        .with_hint(message!("core.connection_security.unknown_raw_mode_hint", modes = modes))
}
