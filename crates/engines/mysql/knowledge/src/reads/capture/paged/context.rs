//! The same observed member, native connection and layout must survive the entire read.
use super::{DigestRead, MysqlSettingsFrame, MysqlSnapshotKind, PagedRead, Recipe};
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
use culprit_model::{Result, coverage::SourcePart};
use culprit_protocol::{CollectionStop, NativeReadContext, SnapshotRecheck, SnapshotScope};

impl From<&Metadata> for MysqlSettingsFrame {
    fn from(meta: &Metadata) -> Self {
        Self { flavor: meta.connection.flavor, version: meta.connection.version.clone() }
    }
}

impl PagedRead {
    /// The built-in safety policy covers this read on some release, so a guard holds its server for the whole read.
    fn is_guarded(&self) -> bool {
        ReadKind::Snapshot(self.kind).declared().is_guarded()
    }

    fn binds_instance_owner(&self) -> bool {
        // Setup, native metadata at both ends and the data read. Digest captures also recheck their Performance Schema
        // layout, look at all digests before and after, and can have to choose among them. Smaller budgets can still
        // return raw observations.
        const CHANNEL_QUERIES: u32 = 17;
        const DIGEST_QUERIES: u32 = 25;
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

    /// Only a capture of the settings says which product's settings they are.
    pub(super) fn settings_frame(
        &self,
        profile: Option<&dyn CaptureProfile>,
        meta: &Metadata,
    ) -> Option<MysqlSettingsFrame> {
        profile.filter(|_| self.kind == MysqlSnapshotKind::Settings).map(|_| MysqlSettingsFrame::from(meta))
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
            if !self.is_guarded() {
                return Err(native::invalid());
            }
            let approved = ReadKind::Snapshot(self.kind).declared().approved;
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

    pub(super) async fn open_digests(
        &self,
        reader: &mut impl QueryRead,
        recipe: Recipe,
        meta: &Metadata,
        layout: &Layout,
    ) -> Result<DigestRead> {
        let earlier = self.earlier.as_deref();
        match self.generation {
            Some(generation) => {
                let reader = &mut SameConnection::new(reader, generation)?;
                DigestRead::open(reader, recipe, meta, layout, &self.budget, earlier).await
            }
            None => DigestRead::open(reader, recipe, meta, layout, &self.budget, earlier).await,
        }
    }

    /// Whether the digests are still the ones that this read has listed, and what the list lacks.
    async fn close_digests(&mut self, reader: &mut impl QueryRead) -> Result<(bool, Option<SourcePart>)> {
        let Some((layout, digests)) = self.layout.as_ref().zip(self.digests.as_mut()) else { return Ok((true, None)) };
        let database = &self.metadata.as_ref().ok_or_else(native::invalid)?.connection.database_name;
        let closing = match self.generation {
            Some(generation) => layout.overview(&mut SameConnection::new(reader, generation)?, database).await?,
            None => layout.overview(reader, database).await?,
        };
        Ok((digests.close(&closing), digests.part(&closing)))
    }

    async fn final_metadata(&self, reader: &mut impl QueryRead, host: &impl CaptureHost) -> Result<Metadata> {
        let target = host.target();
        let acquired = host.profile().is_some();
        if acquired != (self.is_guarded() && self.generation.is_some()) {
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
        let limit = u64::from(self.budget.max_snapshot_rows);
        if let Some(all) = self.all_rows.filter(|&all| all > limit) {
            for scope in &mut scopes {
                if let SnapshotScope::Available { part, .. } = scope {
                    *part = Some(SourcePart::FirstRows { of: Some(all) });
                }
            }
        }
        let mut unchanged = before.same_source(&after);
        if let Some(layout) = &self.layout {
            let final_layout = self.read_layout(reader).await?;
            unchanged &= *layout == final_layout;
            let (same_digests, lacks) = self.close_digests(reader).await?;
            unchanged &= same_digests;
            for scope in &mut scopes {
                if let SnapshotScope::Available { complete, part, .. } = scope {
                    *complete &= !lacks.as_ref().is_some_and(SourcePart::leaves_something_out);
                    part.clone_from(&lacks);
                }
            }
        }
        Ok(SnapshotRecheck {
            settings_context: self.settings_frame(host.profile(), &after),
            execution,
            unchanged,
            observed_until: after.connection.at,
            scopes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{MysqlSnapshotKind, PagedRead};
    use culprit_protocol::CollectionBudget;

    #[test]
    fn a_read_names_its_server_only_if_its_budget_has_room_for_every_query_that_this_takes() {
        let names = |kind, max_queries| {
            let budget = CollectionBudget { max_queries, ..Default::default() };
            PagedRead::new(kind, &budget).binds_instance_owner()
        };
        for (kind, queries) in [
            (MysqlSnapshotKind::Replication, 17),
            (MysqlSnapshotKind::StatementCounters, 25),
            (MysqlSnapshotKind::StatementDefinitions, 25),
        ] {
            assert!(names(kind, queries) && !names(kind, queries - 1), "{queries}");
        }
        assert!(!names(MysqlSnapshotKind::Settings, 128));
    }
}
