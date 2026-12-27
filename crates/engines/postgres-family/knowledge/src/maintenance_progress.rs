//! How a progress view of PostgreSQL and of YugabyteDB names a request and its objects.

use crate::maintenance_command::MaintenanceCommand;
use culprit_model::{ActivityKey, Metric, NativeIdentity, Result, i18n::ReportText, message, t, time::canonical_time};
use culprit_protocol::CollectionStop;
use culprit_protocol::reports::maintenance_progress_report::MaintenanceProgressEntry;

pub const MAX_MAINTENANCE_PROGRESS_PHASE_BYTES: usize = 512;

/// The two native progress readers name objects with OIDs in one observed database.
pub struct ProgressPoint<'a> {
    pub observed_at: &'a str,
    pub actor: &'a ActivityKey,
    pub statement: Option<&'a NativeIdentity>,
    pub database_oid: &'a str,
    pub relation_oid: &'a str,
    pub index_oid: Option<&'a str>,
    pub command: MaintenanceCommand,
    pub phase: &'a str,
}

impl<'a> ProgressPoint<'a> {
    /// Each engine qualifies its own work payload and its command before it
    /// supplies a kind. A malformed envelope cannot issue a key or an entry.
    pub fn qualify(self, work_kind: Option<&'static str>, requires_index: bool) -> Result<QualifiedProgress<'a>> {
        let valid = valid_time(self.observed_at)
            && self.actor.is_valid()
            && self.actor.request.is_some()
            && self.statement.is_none_or(NativeIdentity::is_valid)
            && oid(self.database_oid)
            && self.database_oid != "0"
            && oid(self.relation_oid)
            && self.index_oid.is_none_or(oid)
            && (self.index_oid.is_some() == requires_index)
            && !self.phase.is_empty()
            && self.phase.len() <= MAX_MAINTENANCE_PROGRESS_PHASE_BYTES
            && !self.phase.chars().any(char::is_control);
        let kind = work_kind
            .filter(|kind| valid && !kind.is_empty())
            .ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        Ok(QualifiedProgress { point: self, kind })
    }

    fn object(&self, oid: &str) -> Option<NativeIdentity> {
        (oid != "0").then(|| NativeIdentity::new(oid).qualified("database_oid", self.database_oid))
    }

    pub fn relation_reference(&self) -> Option<NativeIdentity> {
        self.object(self.relation_oid)
    }

    pub fn index_reference(&self) -> Option<NativeIdentity> {
        self.index_oid.and_then(|oid| self.object(oid))
    }
}

/// A native wait and the guidance it licenses are inseparable.
pub struct ProgressWait<Wait> {
    pub evidence: Wait,
    pub explanation: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
}

pub struct QualifiedProgress<'a> {
    point: ProgressPoint<'a>,
    kind: &'static str,
}

impl QualifiedProgress<'_> {
    pub fn key(&self) -> Result<String> {
        let point = &self.point;
        culprit_protocol::capture_digest(&(
            point.actor,
            point.database_oid,
            point.relation_oid,
            point.index_oid,
            point.command,
            self.kind,
        ))
    }

    pub fn entry<Command: From<MaintenanceCommand>, Wait>(
        self,
        (explanation, metrics): (ReportText, Vec<Metric>),
        wait: Option<ProgressWait<Wait>>,
    ) -> Result<MaintenanceProgressEntry<Command, Wait>> {
        let observation_key = self.key()?;
        let point = self.point;
        let (wait, explanation, investigation, verify) = match wait {
            Some(wait) => (Some(wait.evidence), wait.explanation, wait.investigation, wait.verify),
            None => (
                None,
                explanation,
                ReportText::from(message!("view.maintenance_progress.investigate")),
                ReportText::from(message!("view.maintenance_progress.verify")),
            ),
        };
        Ok(MaintenanceProgressEntry {
            observation_key,
            actor: point.actor.clone(),
            database_oid: point.database_oid.to_owned(),
            relation: point.relation_reference(),
            index: point.index_reference(),
            command: point.command.into(),
            phase: point.phase.to_owned(),
            wait,
            title: t!("view.maintenance_progress.entry.title", session = &point.actor.session.id),
            explanation,
            metrics,
            investigation,
            verify,
        })
    }
}

pub fn valid_time(value: &str) -> bool {
    value.len() <= 64 && canonical_time(value).is_ok()
}

pub fn canonical_counter(value: &str) -> bool {
    culprit_model::Counter::parse(value).is_ok()
}

pub fn oid(value: &str) -> bool {
    canonical_counter(value) && value.parse::<u32>().is_ok()
}
