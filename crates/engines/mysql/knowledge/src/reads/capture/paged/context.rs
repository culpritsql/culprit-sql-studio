//! The same observed member, native connection and layout must survive the entire read.
use super::{DigestRead, MysqlSettingsFrame, MysqlSnapshotKind, PagedRead, Recipe};
use crate::reads::ReadKind;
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

    pub(super) async fn read_metadata(&self, reader: &mut impl QueryRead, target: Target<'_>) -> Result<Metadata> {
        metadata::process(reader, target, self.metadata.as_ref()).await
    }

    /// Which product's settings they are. Only a capture of the settings that names its server says it.
    pub(super) fn settings_frame(&self, meta: &Metadata) -> Option<MysqlSettingsFrame> {
        (self.kind == MysqlSnapshotKind::Settings && self.generation.is_some()).then(|| MysqlSettingsFrame::from(meta))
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
        } else if meta.member.is_none() || current.is_none() {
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
        let connection = &self.metadata.as_ref().ok_or_else(native::invalid)?.connection;
        let closing = match self.generation {
            Some(generation) => {
                digests.last_look(&mut SameConnection::new(reader, generation)?, layout, connection).await?
            }
            None => digests.last_look(reader, layout, connection).await?,
        };
        Ok((digests.close(&closing), digests.part(&closing)))
    }

    async fn final_metadata(&self, reader: &mut impl QueryRead, host: &impl CaptureHost) -> Result<Metadata> {
        let target = host.target();
        match self.generation {
            Some(generation) => self.read_metadata(&mut SameConnection::new(reader, generation)?, target).await,
            None => self.read_metadata(reader, target).await,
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
        // A read with a profile has a session, because `bind_owner` refuses one without.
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
            unchanged &= *layout == final_layout;
            let (same_digests, lacks) = self.close_digests(reader).await?;
            unchanged &= same_digests;
            let without_texts = self.digests.as_ref().and_then(|digests| digests.texts.unread());
            for scope in &mut scopes {
                if let SnapshotScope::Available { part, unread_texts, .. } = scope {
                    part.clone_from(&lacks);
                    *unread_texts = without_texts.cloned();
                }
            }
        }
        Ok(SnapshotRecheck {
            settings_context: self.settings_frame(&after),
            execution,
            unchanged,
            observed_until: after.connection.at,
            scopes,
        })
    }
}
