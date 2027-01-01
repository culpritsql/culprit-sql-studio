use crate::{
    native_failures::error_log::CONTEXT_SQL,
    reads::{
        Flavor, Proof,
        capture::recipes::Server,
        native::{
            self,
            instance::{self, Platform},
        },
        session::QueryRead,
    },
};
use culprit_model::Result;

/// The route's verified native hosting instance, and the run of it that answers. An entry of the log can come from an
/// earlier run, so only the read says which run it was, and never the entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    pub instance: instance::Identity,
    log_error_services: String,
}

impl Proof for Context {
    fn statements(_: Server<'_>) -> Vec<String> {
        let started = crate::instance::process_started_sql(Flavor::Mysql);
        vec![crate::instance::PLATFORM_SQL.into(), CONTEXT_SQL.into(), started]
    }

    async fn read(reader: &mut impl QueryRead, require: fn(&Platform) -> Result<()>) -> Result<(Self, String)> {
        let platform = instance::platform(reader).await?;
        require(&platform)?;
        let configuration = native::one(reader, CONTEXT_SQL, vec![]).await?;
        let context = Self {
            instance: platform.identify(reader, &configuration).await?,
            // An empty current pipeline must not erase diagnostics retained from an earlier configuration.
            log_error_services: configuration.native_text("log_error_services")?.ok_or_else(native::invalid)?,
        };
        Ok((context, platform.observed_at))
    }

    fn server(&self) -> &instance::Identity {
        &self.instance
    }
}

/// Which server answers a question about its log.
pub async fn read(reader: &mut impl QueryRead) -> Result<(Context, String)> {
    Context::read(reader, super::require).await
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod tests;
