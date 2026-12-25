//! The same observed member, native connection and layout must survive the entire read.
use super::{MysqlSettingsFrame, MysqlSnapshotKind, PagedRead, Recipe};
use crate::read_request::ReadKind;
use crate::reads::{
    capture::{
        profile::{CaptureHost, CaptureProfile},
        settings_profile,
    },
    native::{
        self,
        metadata::{self, Metadata},
        statements::Layout,
    },
    session::{QueryRead, SameConnection, Target},
};
use culprit_model::Result;
use culprit_protocol::{CollectionStop, NativeReadContext, SnapshotRecheck, SnapshotScope};

impl From<&Metadata> for MysqlSettingsFrame {
    fn from(meta: &Metadata) -> Self {
        Self { flavor: meta.connection.flavor, version: meta.connection.version.clone() }
    }
}

impl PagedRead {
    fn binds_instance_owner(&self) -> bool {
        // Setup, native metadata at both ends and the data read. Digest captures also recheck
        // their Performance Schema layout. Smaller budgets can still return raw observations.
        const CHANNEL_QUERIES: u32 = 17;
        const DIGEST_QUERIES: u32 = 24;
        let required = match self.declared.as_ref() {
            [Recipe::Replication] => CHANNEL_QUERIES,
            [Recipe::Statements | Recipe::Definitions] => DIGEST_QUERIES,
            _ => return false,
        };
        self.budget.max_queries >= required
    }
    pub(super) async fn read_metadata(
        &self,
        reader: &mut impl QueryRead,
        target: Target<'_>,
        acquired: bool,
    ) -> Result<Metadata> {
        if acquired {
            metadata::settings(reader, target).await
        } else if self
            .declared
            .iter()
            .any(|recipe| matches!(recipe, Recipe::Operational(native::operational::Kind::Status)))
        {
            metadata::operational(reader, target).await
        } else if self.binds_instance_owner() && self.metadata.as_ref().is_none_or(|before| before.member.is_some()) {
            metadata::instance_snapshot(reader, target, self.metadata.as_ref().and_then(|before| before.started_second))
                .await
        } else {
            metadata::read(reader, target).await
        }
    }

    /// The driver can still see the held generation while a streaming task owns its connection.
    pub fn check_generation(&self, current: Option<u64>) -> Result<()> {
        if self.generation.is_some_and(|generation| current != Some(generation)) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(())
    }

    pub(super) fn bind_owner(
        &mut self,
        meta: &Metadata,
        profile: Option<&dyn CaptureProfile>,
        opening: Option<u64>,
        current: Option<u64>,
    ) -> Result<Option<NativeReadContext>> {
        if let Some(profile) = profile {
            if !matches!(self.declared.as_ref(), [Recipe::Settings]) {
                return Err(native::invalid());
            }
            let approved = ReadKind::Snapshot(MysqlSnapshotKind::Settings).declared().approved;
            settings_profile::verify_metadata(meta, approved, Some(profile))?;
        } else if !self.binds_instance_owner() || meta.member.is_none() || current.is_none() {
            return Ok(None);
        }
        let generation =
            current.filter(|&generation| generation > 0).ok_or_else(|| CollectionStop::SourceChanged.error())?;
        if opening.is_some_and(|original| original != generation) {
            return Err(CollectionStop::SourceChanged.error());
        }
        let context = meta.activity_context(meta)?;
        if let Some(profile) = profile {
            if !context.has_qualified_local_owner() {
                return Err(CollectionStop::SourceUnavailable.error());
            }
            profile.bind_native(&context, Some(generation))?;
        }
        self.generation = Some(generation);
        Ok(Some(context))
    }

    pub(super) async fn read_layout(&self, reader: &mut impl QueryRead) -> Result<Layout> {
        match self.generation {
            Some(generation) => Layout::read(&mut SameConnection::new(reader, generation)?).await,
            None => Layout::read(reader).await,
        }
    }

    async fn final_metadata(&self, reader: &mut impl QueryRead, host: &impl CaptureHost) -> Result<Metadata> {
        let target = host.target();
        let acquired = host.profile().is_some();
        if acquired != (matches!(self.declared.as_ref(), [Recipe::Settings]) && self.generation.is_some()) {
            return Err(CollectionStop::SourceChanged.error());
        }
        match self.generation {
            Some(generation) => {
                self.read_metadata(&mut SameConnection::new(reader, generation)?, target, acquired).await
            }
            None => self.read_metadata(reader, target, acquired).await,
        }
    }

    pub async fn recheck(
        &mut self,
        reader: &mut impl QueryRead,
        host: &impl CaptureHost,
    ) -> Result<SnapshotRecheck<MysqlSettingsFrame>> {
        let mut scopes = self.completed_scopes()?;
        host.check_profile()?;
        let after = self.final_metadata(reader, host).await?;
        host.check_profile()?;
        let before = self.metadata()?;
        let execution = if self.generation.is_some() {
            let context = before.activity_context(&after)?;
            if let Some(profile) = host.profile() {
                profile.verify_final(&context, reader.connection_generation())?;
            }
            Some(Box::new(context))
        } else {
            None
        };
        let mut unchanged = before.same_source(&after);
        if let Some(layout) = &self.layout {
            let final_layout = self.read_layout(reader).await?;
            unchanged &= layout.columns == final_layout.columns
                && layout.cpu_enabled == final_layout.cpu_enabled
                && layout.digest_enabled == final_layout.digest_enabled;
            if layout.overflow_calls != 0 || final_layout.overflow_calls != 0 {
                for scope in &mut scopes {
                    if let SnapshotScope::Available { complete, .. } = scope {
                        *complete = false;
                    }
                }
            }
        }
        Ok(SnapshotRecheck {
            settings_context: host.profile().map(|_| MysqlSettingsFrame::from(&after)),
            execution,
            unchanged,
            observed_until: after.connection.at,
            scopes,
        })
    }
}
