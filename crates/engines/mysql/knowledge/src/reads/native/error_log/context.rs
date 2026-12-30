use super::{Availability, availability};
pub use crate::native_failures::error_log::unavailable;
use crate::{reads::native, reads::native::instance, reads::session::QueryRead};
use culprit_model::Result;

/// The route's verified native hosting instance, and the run of it that answers. An entry of the log can come from an
/// earlier run, so only the read says which run it was, and never the entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    pub instance: instance::Identity,
    log_error_services: String,
}

pub async fn read<R: QueryRead>(reader: &mut R) -> Result<(Context, String)> {
    let platform = instance::platform(reader).await?;
    let support = availability(platform.flavor, &platform.version, platform.performance_schema);
    if support != Availability::Available {
        return Err(unavailable(support));
    }
    let configuration = native::one(reader, crate::native_failures::error_log::CONTEXT_SQL, vec![]).await?;
    let context = Context {
        instance: platform.identify(reader, &configuration).await?,
        // An empty current pipeline must not erase diagnostics retained from an earlier configuration.
        log_error_services: configuration.native_text("log_error_services")?.ok_or_else(native::invalid)?,
    };
    Ok((context, platform.observed_at))
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod tests;
