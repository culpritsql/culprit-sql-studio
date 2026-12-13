//! Guarded ordinary configuration uses the existing SHOW/global context/pager owners.
use super::*;
#[cfg(test)]
use culprit_mysql_knowledge::reads::capture::settings_profile::bounded_budget;
pub(super) fn verify_metadata(
    metadata: &Metadata,
    profile: Option<&crate::native_profile::NativeProfile>,
) -> Result<()> {
    if !crate::native_profile::supported(metadata.connection.flavor, &metadata.connection.version) {
        return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
    }
    if let Some(profile) = profile {
        profile.verify_metadata(metadata)?;
    }
    Ok(())
}
#[cfg(test)]
mod tests;
