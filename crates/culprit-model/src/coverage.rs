//! Source outcomes, capabilities, and absence evidence shared by capture and snapshots.

use serde::{Deserialize, Serialize};
use std::fmt::Display;
use ts_rs::TS;

use crate::{
    Capability, Error, ErrorCode, LocalizedText, MissingCapability, ServerInfo, UtcInstant,
    error::{DeclaredRight, Held, RefusedAnswer, SourceRefusal},
    error_detail::CollectionStop,
    ids::SourceId,
    moment::MomentTime,
};

pub use crate::error::UnplacedAnswer;

mod closed;
pub(crate) use closed::forget as forget_closed;
pub use closed::{ClosedSource, ClosedSources, HiddenRows};
use closed::{Refused, RefusedRight};
mod query_memory;
pub use query_memory::{QueryMemoryGap, UnlistedQueryMemory, UnlistedReservations};

pub const CATALOG_SOURCE: &str = "catalog";

/// Canonical portable source identifiers shared by snapshot readers and check evidence rules.
/// Engine-specific source identifiers live with their engine owners, never here.
pub mod sources {
    pub const CATALOG: &str = super::CATALOG_SOURCE;
    pub const TABLES: &str = "tables";
    pub const INDEXES: &str = "indexes";
    pub const COLUMNS: &str = "columns";
    pub const FOREIGN_KEYS: &str = "foreign_keys";
    pub const CHECK_CONSTRAINTS: &str = "check_constraints";
    pub const TRIGGERS: &str = "triggers";
    pub const PARTITIONS: &str = "partitions";
    pub const STATISTICS: &str = "statistics";
    pub const TABLE_STORAGE: &str = "table storage";
    /// The rows written to each table, on an engine that counts them apart from the tables.
    pub const TABLE_WRITES: &str = "table-writes";
    pub const WORKLOAD: &str = "workload";
    pub const QUERY_FAMILIES: &str = "query_families";
    pub const QUERY_WAITS: &str = "query_waits";
    pub const QUERY_COSTS: &str = "query costs";
    pub const QUERY_ERRORS: &str = "query errors";
    pub const HISTOGRAMS: &str = "histograms";
    pub const SETTINGS: &str = "settings";
    pub const FILE_LATENCY: &str = "file latency";
    /// Where a scan's record of a file's space goes, by the kind of the file.
    pub const FILE_CAPACITY: &str = "file_capacity";
    pub const LOG_CAPACITY: &str = "log_capacity";
    pub const TEMP_CAPACITY: &str = "temp_capacity";
    /// The server's processor, memory and I/O over time.
    pub const RESOURCES: &str = "resources";
    /// Single counters that a scan reads beside its reports.
    pub const SIGNALS: &str = "signals";
    pub const DEADLOCKS: &str = "deadlocks";
    pub const SIZES: &str = "sizes";
    pub const CONSTRAINTS: &str = "constraints";
    pub const WAITS: &str = "waits";
    pub const NATIVE_FAILURES: &str = "native failures";
    pub const OPEN_TRANSACTIONS: &str = "open transactions";
    pub const REPLICATION: &str = "replication";
    pub const SEQUENCE_CAPACITY: &str = "sequence_capacity";
}

/// What actually happened when a source was read. Notes are prose, never a success/failure protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum SourceState {
    Collected,
    Empty,
    Partial,
    Unavailable,
    NotApplicable,
}

/// Source names are open identifiers so an embedding provider can declare its own sources.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct SourceOutcome {
    #[ts(type = "string")]
    pub source: SourceId,
    pub state: SourceState,
    pub reason: Option<crate::LocalizedText>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CollectorNote {
    pub collector: String,
    pub message: crate::LocalizedText,
    /// The table it is about (`schema.table`), where it is about one: what its view shows it under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub table: Option<String>,
}

impl CollectorNote {
    pub fn recorded(collector: &str, message: crate::i18n::Message) -> Self {
        Self { collector: collector.into(), message: message.into(), table: None }
    }

    pub fn refresh_language(&mut self) {
        self.message.render();
    }
}

pub fn same_source(a: &str, b: &str) -> bool {
    let normalize = |byte: u8| if byte == b' ' { b'_' } else { byte.to_ascii_lowercase() };
    a.len() == b.len() && a.bytes().map(normalize).eq(b.bytes().map(normalize))
}

impl SourceOutcome {
    pub fn report_reason(&self) -> Option<crate::i18n::ReportText> {
        self.reason.as_ref().map(crate::i18n::ReportText::from)
    }

    pub fn reason_text(&self) -> Option<&str> {
        self.reason.as_ref().map(crate::LocalizedText::text)
    }

    pub fn refresh_language(&mut self) {
        if let Some(reason) = &mut self.reason {
            reason.render();
        }
    }

    /// Combine independently read parts conservatively. A successful part cannot erase a failed part.
    fn merge(&mut self, other: Self) {
        use SourceState::*;
        self.state = match (self.state, other.state) {
            (a, b) if a == b => a,
            (Collected, Empty) | (Empty, Collected) => Collected,
            _ => Partial,
        };
        if let Some(incoming) = other.reason {
            use crate::i18n::Message;
            let incoming = incoming.message();
            let message = match self.reason.take() {
                Some(existing) => {
                    let existing = existing.message();
                    if existing == incoming { existing } else { Message::paragraph(vec![existing, incoming]) }
                }
                None => incoming,
            };
            self.reason = Some(message.into());
        }
    }
}

/// One source a provider reads from its engine: a statistics view, the catalog, a log. Each provider declares its
/// sources in one list (`<provider>/src/sources.rs`), so what a scan reads on an engine is a table anyone can read, and
/// reading one goes through [`Coverage::read`], so what a failing source means is said once for every engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Source {
    /// Its name in the scan's notes: "tables", "query_store".
    pub name: &'static str,
    /// Catalog key describing what it reads, used in "Reading {reads} failed".
    pub reads: crate::i18n::CatalogKey<'static>,
    /// What the checks get from it: the capabilities a failure locks. Empty for a source that only adds detail.
    pub delivers: &'static [Capability],
    /// What a login needs to read it, so that a refusal can name it. Empty if every login may read it.
    pub needs: &'static [DeclaredRight],
}

impl Source {
    /// An application's statement log can supply a workload independently of the database driver.
    pub const QUERY_LOG: Self = Self {
        name: "query log",
        reads: crate::catalog_key!("engine.query_log.source.reads"),
        delivers: &[Capability::QueryLog],
        needs: &[],
    };
    pub const SHARED_RESOURCE_DETAILS: Self = Self {
        name: "shared-resource-details",
        reads: crate::catalog_key!("provider.shared_resources.details"),
        delivers: &[],
        needs: &[],
    };
    pub const CURRENT_REQUEST_MEMORY: Self = Self {
        name: "current request memory",
        reads: crate::catalog_key!("provider.request_memory.details"),
        delivers: &[],
        needs: &[],
    };
    /// What [`Self::reads`] is for a source whose name already says what it reads. Every language says it with that name, so
    /// such a source needs no message of its own.
    pub const BY_NAME: crate::i18n::CatalogKey<'static> = crate::catalog_key!("model.source.by_name");

    pub fn description(&self) -> String {
        self.reads_message().render()
    }

    fn reads_message(&self) -> crate::i18n::Message {
        if self.reads == Self::BY_NAME {
            return crate::message!("model.source.by_name", source = crate::i18n::MessageValue::name(self.name));
        }
        crate::i18n::Message::catalog(self.reads, &[])
    }

    /// What this login lacks to read it, on a server that the declarations call by one of these names.
    pub fn closed_message(&self, platforms: &[&str]) -> crate::i18n::Message {
        Refused { source: *self, right: RefusedRight::Declared(self.needs) }.reason(platforms)
    }
}

impl Serialize for Source {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut source = serializer.serialize_struct("Source", 4)?;
        source.serialize_field("name", self.name)?;
        source.serialize_field("reads", &self.description())?;
        source.serialize_field("delivers", self.delivers)?;
        source.serialize_field("needs", &self.needs.iter().map(ToString::to_string).collect::<Vec<_>>())?;
        source.end()
    }
}

/// The rows of a read that has a limit. The read asks for one row more than it keeps, so it knows whether there are more.
#[derive(Debug)]
pub struct Bounded<T> {
    rows: Vec<T>,
    /// How many rows the read kept, whatever a reader makes of them.
    read: usize,
    more: bool,
}

impl<T> Bounded<T> {
    pub fn of(mut rows: Vec<T>, limit: usize) -> Self {
        let more = rows.len() > limit;
        rows.truncate(limit);
        Self { read: rows.len(), rows, more }
    }

    /// Like [`Self::of`], for rows that say something together, as the columns of a table do. A group that the limit
    /// cuts is left out: its last rows would be missing without a word.
    pub fn of_groups(mut rows: Vec<T>, limit: usize, same: impl Fn(&T, &T) -> bool) -> Self {
        rows.truncate(limit.saturating_add(1));
        let next = if rows.len() > limit { rows.pop() } else { None };
        if let Some(next) = &next {
            while rows.last().is_some_and(|last| same(last, next)) {
                rows.pop();
            }
        }
        Self { read: rows.len(), rows, more: next.is_some() }
    }

    /// What a reader makes of the rows. Whether there are more stays as it was read.
    pub fn read_as<U, E>(self, read: impl FnOnce(Vec<T>) -> Result<Vec<U>, E>) -> Result<Bounded<U>, E> {
        Ok(Bounded { rows: read(self.rows)?, read: self.read, more: self.more })
    }

    /// The rows, and whether there are more.
    pub fn into_parts(self) -> (Vec<T>, bool) {
        (self.rows, self.more)
    }
}

/// The capabilities a scan's sources delivered, the ones they couldn't (with why and how to fix it), and notes.
#[derive(Default, Debug, Clone)]
pub struct Coverage {
    have: Vec<Capability>,
    missing: Vec<MissingCapability>,
    notes: Vec<CollectorNote>,
    sources: Vec<SourceOutcome>,
    refused: Vec<Refused>,
    /// The sources that were read although their server may have left out rows without a word, see [`Self::seen_with`].
    unproven: Vec<Source>,
    /// What the declarations of the rights call this server.
    platforms: &'static [&'static str],
}

impl Coverage {
    /// A right can have another name on each platform. With this, a refusal names only the one of this server.
    pub fn on_platforms(mut self, platforms: &'static [&'static str]) -> Self {
        self.platforms = platforms;
        self
    }

    /// What this login couldn't read for want of a right: one entry for each right.
    pub fn closed(&self) -> Vec<ClosedSources> {
        closed::grouped(&self.refused, self.platforms)
    }

    /// A requested profile with no native implementation is unavailable, never healthy absence or a failed scan.
    pub fn shared_resource_details_unavailable_in(&mut self, engine_label: &str) {
        self.source_failed(
            &Source::SHARED_RESOURCE_DETAILS,
            &Error::new(
                ErrorCode::Unsupported,
                crate::message!("provider.shared_resources.unsupported", engine = engine_label),
            ),
        );
    }
    /// Native per-request memory is a capability; an unsupported explicit request never becomes a measured zero.
    pub fn request_memory_unavailable_in(&mut self, engine_label: &str) {
        self.source_failed(
            &Source::CURRENT_REQUEST_MEMORY,
            &Error::new(
                ErrorCode::Unsupported,
                crate::message!("provider.request_memory.unsupported", engine = engine_label),
            ),
        );
    }

    pub fn is_empty(&self) -> bool {
        self.have.is_empty() && self.missing.is_empty() && self.notes.is_empty() && self.sources.is_empty()
    }

    /// Start from what a probe already found: the capabilities the login and server settings allow, and what they
    /// don't. Sources then confirm them, or [`Coverage::lost_capability`] one they couldn't read after all.
    pub fn with(have: Vec<Capability>, missing: Vec<MissingCapability>) -> Self {
        Coverage { have, missing, ..Self::default() }
    }

    /// Record a source outcome with its original message for later readers.
    pub fn recorded(&mut self, source: &Source, state: SourceState, reason: impl Into<Option<crate::i18n::Message>>) {
        self.unproven.extend(closed::unproven(source, state));
        self.record_named(source.name, state, reason.into().map(crate::LocalizedText::from));
    }

    /// Finish decoding a successful read. A previous failure or partial result is never cleared by this update.
    pub fn completed(&mut self, source: &Source, rows: usize) {
        let state = if rows == 0 { SourceState::Empty } else { SourceState::Collected };
        if let Some(existing) = self.sources.iter_mut().find(|s| same_source(&s.source, source.name))
            && matches!(existing.state, SourceState::Collected | SourceState::Empty)
        {
            existing.state = state;
        } else {
            self.recorded(source, state, None);
        }
    }

    fn record_named(&mut self, name: &str, state: SourceState, reason: Option<crate::LocalizedText>) {
        match SourceId::parse(name) {
            Ok(source) => self.record(SourceOutcome { source, state, reason }),
            Err(error) => self.note(name, error.message_source()),
        }
    }

    fn record(&mut self, outcome: SourceOutcome) {
        merge_outcome(&mut self.sources, outcome);
    }

    /// The checks know a part of what this read measured by another name, and that part ended as the read did.
    pub fn known_as(&mut self, read: &Source, part: &Source) {
        if let Some(SourceOutcome { state, reason, .. }) = source_outcome(&self.sources, read.name).cloned() {
            self.record_named(part.name, state, reason);
        }
    }

    /// Some objects or measurements could not be read, though the source delivered useful data.
    pub fn partial(&mut self, source: &Source, reason: impl Into<crate::i18n::Message>) {
        let reason = reason.into();
        self.note(source.name, reason.clone());
        self.recorded(source, SourceState::Partial, reason);
    }

    /// How a source ended that a read describes as a saved capture has it. The scan names a missing right once for all its
    /// sources, so the right goes there and not into the words of this one.
    pub fn captured(&mut self, source: &Source, read: &StateSourceCoverage, rows: usize) -> crate::Result<()> {
        let SourceOutcome { state, reason, .. } = read_outcome(read, rows, true)?;
        let right = read.missing_right.as_ref().map(|right| match right {
            MissingRight::Named { rights } if *right != MissingRight::named(source.needs) => {
                RefusedRight::Said(rights.clone())
            }
            _ => RefusedRight::Declared(source.needs),
        });
        match right.filter(RefusedRight::has_a_name) {
            Some(right) => drop(self.source_closed(source, state, right)),
            None => self.recorded(source, state, reason.map(|reason| reason.message())),
        }
        Ok(())
    }

    /// The source delivered useful data, and this error kept the rest of it. `needs` is what a login needs for that rest.
    pub fn partly_failed(&mut self, source: &Source, error: &Error, needs: &'static [DeclaredRight]) {
        match RefusedRight::of(needs, error) {
            Some(right) if right.has_a_name() => {
                self.source_closed(source, SourceState::Partial, right);
            }
            _ => self.partial(source, error.message_source()),
        }
    }

    /// The engine or configuration does not have this source. This is different from an unreadable source.
    pub fn not_applicable(&mut self, source: &Source, reason: impl Into<crate::i18n::Message>) {
        let reason = reason.into();
        if let Some(existing) = self.sources.iter_mut().find(|s| same_source(&s.source, source.name))
            && matches!(existing.state, SourceState::Collected | SourceState::Empty)
        {
            // A successful configuration probe may establish that the source does not apply.
            existing.state = SourceState::NotApplicable;
            existing.reason = Some(reason.into());
        } else {
            self.recorded(source, SourceState::NotApplicable, reason);
        }
    }

    /// Source outcomes, including successful reads. `finish` retains its original public tuple contract.
    pub fn outcomes(&self) -> Vec<SourceOutcome> {
        let mut outcomes = self.sources.clone();
        self.name_the_rights(outcomes.iter_mut().filter_map(|outcome| outcome.reason.as_mut()));
        outcomes
    }

    /// A part of a scan doesn't know its server, so it named the right with all its names.
    fn name_the_rights<'a>(&self, reasons: impl Iterator<Item = &'a mut LocalizedText>) {
        let named: Vec<_> =
            self.refused.iter().map(|refused| (refused.reason(&[]), refused.reason(self.platforms))).collect();
        for reason in reasons {
            for (said, then) in named.iter().filter(|(said, then)| said != then) {
                let known = reason.message();
                if let Some(now) = known.clone().saying_instead(said, Some(then)).filter(|now| *now != known) {
                    *reason = now.into();
                }
            }
        }
    }

    /// Attach a later collector's evidence and capability changes without losing the main collector's account. An owner
    /// that didn't ask what its login may see gets the same words as one whose server didn't say it.
    pub fn apply_to(
        self,
        server: &mut ServerInfo,
        notes: &mut Vec<CollectorNote>,
        sources: &mut Vec<SourceOutcome>,
        closed: &mut Vec<ClosedSources>,
    ) {
        let seen = self.seen_with(|_| Held::NotKnown);
        closed::merge(closed, seen.closed());
        let (have, missing, added_notes, outcomes) = seen.into_parts();
        for outcome in outcomes {
            merge_outcome(sources, outcome);
        }
        for capability in have {
            server.deliver(capability);
        }
        for missing in missing {
            server.capabilities.retain(|c| *c != missing.capability);
            server.missing.retain(|m| m.capability != missing.capability);
            server.missing.push(missing);
        }
        server.capabilities.sort();
        notes.extend(added_notes);
    }

    /// A source delivered `capability`.
    pub fn delivered(&mut self, capability: Capability) {
        if !self.have.contains(&capability) {
            self.have.push(capability);
        }
    }

    /// `capability` isn't available: the setting is off, the edition lacks it, the login can't read it. The first
    /// reason given for a capability is kept.
    pub fn lacking(&mut self, capability: Capability, reason: crate::i18n::Message, fix: Option<crate::i18n::Message>) {
        let mut missing = MissingCapability::new(capability, reason);
        if let Some(fix) = fix {
            missing = missing.with_fix(fix);
        }
        self.missing_capability(missing);
    }

    /// Keep the provider's structured repair with its explanation. The first diagnosis owns the repair.
    pub fn missing_capability(&mut self, missing: MissingCapability) {
        if !self.missing.iter().any(|m| m.capability == missing.capability) {
            self.missing.push(missing);
        }
    }

    /// A capability the probe expected that a source then couldn't deliver: no longer available, and missing with why.
    /// Unlike [`Coverage::lacking`], this overrides an earlier `delivered`, and its reason replaces one the probe gave:
    /// the source knows more about why.
    pub fn lost_capability(&mut self, missing: MissingCapability) {
        self.have.retain(|c| *c != missing.capability);
        self.missing.retain(|m| m.capability != missing.capability);
        self.missing_capability(missing);
    }

    /// A capability the probe expected that turned out to hold nothing (no statement could be planned, nothing was timed),
    /// without a missing reason of its own: the scan's notes, or the views that read it, say why.
    pub fn withdraw(&mut self, capability: Capability) {
        self.have.retain(|c| *c != capability);
    }

    /// Something the reader of the report should know about what `source` read, without a capability at stake.
    pub fn note(&mut self, source: &str, message: impl Into<crate::i18n::Message>) {
        self.notes.push(CollectorNote::recorded(source, message.into()));
    }

    /// Say which counts of `source` weren't read. Rows that are missing because of them make it partial.
    pub fn unread_counts(&mut self, source: &Source, counts: &[UnreadCount]) {
        for count in counts {
            let message = count.message(source.name);
            if count.rows_left_out {
                self.partial(source, message);
            } else {
                self.note(source.name, message);
            }
        }
    }

    /// `source` was read, and this is what its rows lack.
    pub fn lacks(&mut self, source: &Source, rows: usize, part: SourcePart) {
        let read = StateSourceCoverage::collected(source.name.into(), rows as u32).with_part(Some(part));
        if let Some(reason) = read.missing_rows_message().or_else(|| read.first_rows_message()) {
            self.partial(source, reason);
        }
    }

    /// `source` read part of what it should about one table (`schema.table`): a note about that table, and the
    /// source partial.
    pub fn partial_table(&mut self, source: &Source, table: &str, reason: impl Into<crate::i18n::Message>) {
        let reason = reason.into();
        let mut note = CollectorNote::recorded(source.name, reason.clone());
        note.table = Some(table.into());
        self.notes.push(note);
        self.recorded(source, SourceState::Partial, reason);
    }

    /// What reading `source` gave: its value, or `None` with the failure recorded. A failing source never fails the scan:
    /// a note with the error, and each capability it delivers lost with the source's own reason (a permission error
    /// says the login lacks the permission, and the error's hint, the statement that grants it, is the fix).
    pub fn read<T>(&mut self, source: &Source, result: Result<T, Error>) -> Option<T> {
        match result {
            Ok(value) => {
                self.recorded(source, SourceState::Collected, None);
                Some(value)
            }
            Err(error) => {
                self.source_failed(source, &error);
                None
            }
        }
    }

    /// One value of `source` that has a read of its own: without it the source is partial, and the reason names the value.
    pub fn read_value<T>(
        &mut self,
        source: &Source,
        reads: crate::i18n::Message,
        result: Result<T, Error>,
    ) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                let error = error.message_source();
                self.partial(source, crate::message!("model.source.reading_failed", reads = reads, error = error));
                None
            }
        }
    }

    /// A successful empty catalog is evidence too; a failed catalog is never an empty one.
    pub fn read_rows<T>(&mut self, source: &Source, result: Result<Vec<T>, Error>) -> Option<Vec<T>> {
        self.read_bounded(source, result.map(|rows| Bounded { read: rows.len(), rows, more: false }))
    }

    /// The rows of a read with a limit. If there are more, the source is partial: a row that is missing isn't gone.
    pub fn read_bounded<T>(&mut self, source: &Source, result: Result<Bounded<T>, Error>) -> Option<Vec<T>> {
        match result {
            Ok(Bounded { rows, read, more: true }) => {
                self.partial(source, crate::message!("collection.more_rows", rows = read, source = source.name));
                Some(rows)
            }
            Ok(Bounded { rows, more: false, .. }) => {
                self.recorded(source, if rows.is_empty() { SourceState::Empty } else { SourceState::Collected }, None);
                Some(rows)
            }
            Err(error) => {
                self.source_failed(source, &error);
                None
            }
        }
    }

    /// Record that reading `source` failed with `error` (see [`Coverage::read`]), for a source read in parts.
    pub fn source_failed(&mut self, source: &Source, error: &Error) {
        self.source_failed_with_action(source, error, None);
    }

    /// Preserve a permission repair as structured SQL throughout the source failure path.
    pub fn source_failed_with_action(&mut self, source: &Source, error: &Error, action: Option<crate::AdviceSql>) {
        if let Some(right) = RefusedRight::of(source.needs, error) {
            let reason = self.source_closed(source, SourceState::Unavailable, right);
            return self.lost_with(source, reason, error.hint_source(), action);
        }
        let message = error.message_source();
        let message = match error.refused_answer().map(RefusedAnswer::message) {
            // It says more than the stop, which is the same for every column.
            Some(refused) if message == CollectionStop::InvalidPage.message() => refused,
            // A reader's own sentence names what it wanted to read.
            Some(refused) => crate::i18n::Message::paragraph(vec![message, refused]),
            None => message,
        };
        self.recorded(source, SourceState::Unavailable, message.clone());
        self.note(source.name, message.clone());
        let reason = crate::message!("model.source.reading_failed", reads = source.reads_message(), error = message);
        self.lost_with(source, reason, error.hint_source(), None);
    }

    /// The login may not see this part of a source, while the rest of it was read. The source keeps its state.
    pub fn part_closed(&mut self, part: &Source, action: Option<crate::AdviceSql>) {
        let reason = self.refuse(part, RefusedRight::Declared(part.needs));
        self.lost_with(part, reason, None, action);
    }

    /// The login may not read it. That is said once for each right, so there is no note about this source alone.
    fn source_closed(&mut self, source: &Source, state: SourceState, right: RefusedRight) -> crate::i18n::Message {
        let reason = self.refuse(source, right);
        self.recorded(source, state, reason.clone());
        reason
    }

    fn refuse(&mut self, source: &Source, right: RefusedRight) -> crate::i18n::Message {
        let refused = Refused { source: *source, right };
        let reason = refused.reason(&[]);
        self.refused.push(refused);
        reason
    }

    fn lost_with(
        &mut self,
        source: &Source,
        reason: crate::i18n::Message,
        hint: Option<crate::i18n::Message>,
        action: Option<crate::AdviceSql>,
    ) {
        for capability in source.delivers {
            let missing = MissingCapability::new(*capability, reason.clone());
            self.lost_capability(match (&action, &hint) {
                (Some(grant), _) => missing.with_action(grant.clone(), None),
                (None, Some(hint)) => missing.with_fix(hint.clone()),
                (None, None) => missing,
            });
        }
    }

    /// A failed shared connection prevents every source assigned to it from being read.
    pub fn sources_failed(&mut self, sources: &[Source], error: &Error) {
        for source in sources {
            self.source_failed(source, error);
        }
    }

    /// Take in what another part of the scan found (sources read on another connection, concurrently).
    pub fn merge(&mut self, other: Coverage) {
        for outcome in other.sources {
            self.record(outcome);
        }
        for capability in other.have {
            self.delivered(capability);
        }
        for m in other.missing {
            self.missing_capability(m);
        }
        self.notes.extend(other.notes);
        self.refused.extend(other.refused);
        self.unproven.extend(other.unproven);
        if self.platforms.is_empty() {
            self.platforms = other.platforms;
        }
    }

    pub fn has(&self, capability: Capability) -> bool {
        self.have.contains(&capability)
    }

    /// The account for the snapshot: what was delivered (sorted), what wasn't (a capability one source delivered isn't
    /// missing because another couldn't), and the notes.
    pub fn finish(self) -> (Vec<Capability>, Vec<MissingCapability>, Vec<CollectorNote>) {
        let (have, missing, notes, _) = self.into_parts();
        (have, missing, notes)
    }

    /// What a person who looks at one moment has to know about its sources: why one of them is missing or incomplete, in
    /// its own words, and whatever else was noted about it. A scan says the refusals once for each right instead.
    pub fn problems(self) -> Vec<CollectorNote> {
        let outcomes = self.outcomes();
        let reasons = outcomes.iter().filter_map(|outcome| {
            let reason = source_gap(&outcomes, &[outcome.source.as_str()])?;
            Some(CollectorNote::recorded(&outcome.source, reason.message()))
        });
        let reasons: Vec<_> = reasons.collect();
        let is_said = |note: &CollectorNote| {
            let said = note.message.message();
            reasons.iter().any(|gap| same_source(&gap.collector, &note.collector) && gap.message.message().says(&said))
        };
        let others: Vec<_> = self.notes.into_iter().filter(|note| !is_said(note)).collect();
        reasons.into_iter().chain(others).collect()
    }

    /// The complete snapshot projection, including the outcome of every recorded source.
    pub fn into_parts(mut self) -> (Vec<Capability>, Vec<MissingCapability>, Vec<CollectorNote>, Vec<SourceOutcome>) {
        let sources = self.outcomes();
        let mut missing = std::mem::take(&mut self.missing);
        missing.retain(|m| !self.have.contains(&m.capability));
        self.name_the_rights(missing.iter_mut().map(|missing| &mut missing.reason));
        self.have.sort();
        (self.have, missing, self.notes, sources)
    }
}

fn merge_outcome(outcomes: &mut Vec<SourceOutcome>, outcome: SourceOutcome) {
    if let Some(existing) = outcomes.iter_mut().find(|s| same_source(s.source.as_str(), outcome.source.as_str())) {
        existing.merge(outcome);
    } else {
        outcomes.push(outcome);
    }
}

pub fn source_outcome<'a>(outcomes: &'a [SourceOutcome], name: &str) -> Option<&'a SourceOutcome> {
    outcomes.iter().find(|outcome| same_source(outcome.source.as_str(), name))
}

/// A read's rows agree on one source and are compatible with its recorded outcome.
pub fn consistent_source<'a>(
    source: Option<&SourceOutcome>,
    native_sources: impl IntoIterator<Item = &'a str>,
) -> bool {
    let mut names = native_sources.into_iter();
    let first = names.next();
    let incompatible = source.is_some_and(|source| match source.state {
        SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable => first.is_some(),
        SourceState::Collected => first.is_none(),
        SourceState::Partial => false,
    });
    let expected = source.map(|source| source.source.as_str()).or(first);
    !incompatible && first.is_none_or(|name| Some(name) == expected) && names.all(|name| Some(name) == expected)
}

/// Why one of these sources didn't deliver in full: its recorded outcome, partial or unavailable. Notes are prose,
/// never read as a failure; a source the scan didn't record has no problem to report (and no clean result either).
pub fn source_problem(outcomes: &[SourceOutcome], names: &[&str]) -> Option<String> {
    source_gap(outcomes, names).map(|reason| reason.to_string())
}

/// [`source_problem`] with the recipe that a shared copy needs to show it.
pub fn source_gap(outcomes: &[SourceOutcome], names: &[&str]) -> Option<LocalizedText> {
    names.iter().find_map(|name| {
        let outcome = source_outcome(outcomes, name)?;
        let unexplained = match outcome.state {
            SourceState::Partial => crate::message!("evidence.named_source_partial", name = *name),
            SourceState::Unavailable => crate::message!("evidence.named_source_unavailable", name = *name),
            SourceState::Collected | SourceState::Empty | SourceState::NotApplicable => return None,
        };
        Some(outcome.reason.clone().unwrap_or_else(|| unexplained.into()))
    })
}

/// A column where the server sent a number that can't be a count: a negative one, or one that is too big.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct UnreadCount {
    pub column: String,
    pub rows: u32,
    /// The source lacks these rows. Otherwise it has them, without this value.
    pub rows_left_out: bool,
}

impl UnreadCount {
    /// Count one more row under its column.
    pub fn record(counts: &mut Vec<Self>, column: &str, rows_left_out: bool) {
        match counts.iter_mut().find(|count| count.column == column && count.rows_left_out == rows_left_out) {
            Some(count) => count.rows = count.rows.saturating_add(1),
            None => counts.push(Self { column: column.into(), rows: 1, rows_left_out }),
        }
    }

    pub fn message(&self, source: &str) -> crate::i18n::Message {
        if self.rows_left_out {
            crate::message!("collection.rows_left_out", rows = self.rows, source = source, column = &self.column)
        } else {
            crate::message!("collection.unread_count", rows = self.rows, source = source, column = &self.column)
        }
    }
}

/// A server that hides when it was started, and names itself. An engine says this only where the name stands for one
/// server alone, and where the key of a session never comes back there, also after a restart. So a session can be followed,
/// and only what has no such key can be of another run.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct HiddenStart {
    /// What the server hides, and the right that shows it.
    pub answer: UnplacedAnswer,
    /// The server was already running at this time, by its own clock, because a session of the read has been there since
    /// then. `None` if none of them shows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub ran_since: Option<UtcInstant>,
}

impl HiddenStart {
    /// Whether the server that was read is certainly the same run as the one that was read at `before`.
    pub fn ran_through_since(&self, before: &UtcInstant) -> bool {
        self.ran_since.as_ref().is_some_and(|since| since < before)
    }

    pub fn is_valid(&self) -> bool {
        self.answer.is_valid() && self.answer.right.is_some()
    }

    pub fn message(&self) -> crate::i18n::Message {
        let permission = self.answer.right.as_deref().unwrap_or(&self.answer.missing);
        crate::message!("collection.hidden_start", permission = permission)
    }
}

/// How many entries of a list one capture read, when it takes the ones that cost the server the most first.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct CostliestPart {
    #[ts(type = "number")]
    pub read: u64,
    #[ts(type = "number")]
    pub of: u64,
}

impl CostliestPart {
    fn message(self, source: &str, at_least: bool) -> crate::i18n::Message {
        let count = |entries: u64| crate::i18n::MessageValue::Count(entries as f64);
        let (read, of) = (count(self.read), count(self.of));
        if at_least {
            crate::message!("collection.costliest_part.at_least", source = source, read = read, of = of)
        } else {
            crate::message!("collection.costliest_part", source = source, read = read, of = of)
        }
    }
}

/// The kinds of failure that one read shows, when the server had more of them than the read has room for. It begins with
/// those that are frequent enough for an incident.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct FailureKindsPart {
    #[ts(type = "number")]
    pub read: u64,
    #[ts(type = "number")]
    pub of: u64,
    /// So many of those left out are frequent enough too.
    #[ts(type = "number")]
    pub enough_left_out: u64,
}

impl FailureKindsPart {
    fn is_valid(self) -> bool {
        self.of.checked_sub(self.read).is_some_and(|left_out| left_out > 0 && self.enough_left_out <= left_out)
    }

    pub fn message(self, source: &str) -> crate::i18n::Message {
        let count = |kinds: u64| crate::i18n::MessageValue::Count(kinds as f64);
        let (read, of) = (count(self.read), count(self.of));
        let part = crate::message!("collection.failure_kinds", source = source, read = read, of = of);
        if self.enough_left_out == 0 {
            return part;
        }
        let left_out = crate::message!("collection.failure_kinds.enough", kinds = count(self.enough_left_out));
        crate::i18n::Message::append_paragraph(part, left_out)
    }
}

/// The calls that a server counted without saying of which statement, because its list of statements was full.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct CallsWithoutEntry {
    #[ts(type = "number")]
    pub calls: u64,
    /// How many of them came since the read before. Absent if nobody knows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub since_read_before: Option<u64>,
}

impl CallsWithoutEntry {
    /// Without a new call of this kind, the list has all that has run since the read before.
    pub fn leaves_something_out(self) -> bool {
        self.since_read_before != Some(0)
    }

    fn is_valid(self) -> bool {
        self.calls > 0 && self.since_read_before.is_none_or(|since| since <= self.calls)
    }

    fn message(self, source: &str) -> crate::i18n::Message {
        let count = |calls: u64| crate::i18n::MessageValue::Count(calls as f64);
        match self.since_read_before {
            Some(since) => crate::message!(
                "collection.calls_without_entry.since",
                source = source,
                calls = count(self.calls),
                since = count(since)
            ),
            None => crate::message!("collection.calls_without_entry", source = source, calls = count(self.calls)),
        }
    }
}

/// What a server ran and keeps no text for, because a client had prepared it. Each statement that the server lists is
/// counted in full, so its numbers can still be compared.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct PreparedRuns {
    #[ts(type = "number")]
    pub runs: u64,
    #[ts(type = "number")]
    pub time_us: u64,
    /// The time of everything else that ran, from the same counters.
    #[ts(type = "number")]
    pub other_time_us: u64,
    /// When the read before ended, if these are the runs since then. Without it, they are all that the server counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "string")]
    pub since: Option<UtcInstant>,
}

impl PreparedRuns {
    /// What came since an earlier look. None if the server has begun to count again in between.
    pub fn since_then(&self, earlier: &Self, at: UtcInstant) -> Option<Self> {
        let other_time_us = self.other_time_us.checked_sub(earlier.other_time_us)?;
        // Without the runs of Culprit itself, which the server adds up a moment later, the others can go back a little.
        let (runs, time_us) = (self.runs.saturating_sub(earlier.runs), self.time_us.saturating_sub(earlier.time_us));
        Some(Self { runs, time_us, other_time_us, since: Some(at) })
    }

    fn is_valid(&self) -> bool {
        self.runs > 0
    }

    pub fn message(&self) -> crate::i18n::Message {
        use crate::i18n::MessageValue::{Count, Duration, Percent, Timestamp};
        let time = Duration(self.time_us as f64 / 1000.0);
        let share = Percent(self.time_us as f64 / (self.time_us as f64 + self.other_time_us as f64).max(1.0));
        match &self.since {
            Some(since) => crate::message!(
                "collection.prepared_runs.since",
                runs = Count(self.runs as f64),
                time = time,
                share = share,
                since = Timestamp(since.as_str().to_owned())
            ),
            None => {
                crate::message!("collection.prepared_runs", runs = Count(self.runs as f64), time = time, share = share)
            }
        }
    }
}

/// Why a capture that ended in good order doesn't have all rows of a source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourcePart {
    Costliest(CostliestPart),
    /// The list of the entries ended at its own row limit, so there are at least this many.
    CostliestOfMore(CostliestPart),
    FailureKinds(FailureKindsPart),
    /// The first rows up to a row limit. The source has more. `of` is how many it has, if the server said so.
    FirstRows {
        of: Option<u64>,
    },
    /// As many rows as one read may bring, and how they were chosen among all that the source has.
    Chosen {
        of: u64,
        by: ChosenBy,
    },
    /// The newest rows, and the newest one of each kind. The source has more, and nobody counted them.
    NewestOfEachKind,
    /// The first rows up to a limit of bytes. The next one had no room any more.
    FirstBytes,
    /// A list of tables, or of what belongs to them, that was read in several parts.
    Tables(ListedTables),
    /// A list without what belongs to some tables. `rest` is what it lacks besides.
    WithoutUnopened {
        tables: UnopenedTables,
        rest: Option<Box<SourcePart>>,
    },
    /// A list without its rows of some tables, because nobody could tell which ones they are. `rest` is what it lacks
    /// besides.
    WithoutUnmatched {
        tables: Box<UnmatchedTables>,
        rest: Option<Box<SourcePart>>,
    },
    /// One statement read this source together with others and ended at its limit of rows. A row that it left out can
    /// belong to any of them, so nobody knows whether this source has more.
    UnknownRest,
    /// The server had no room left for further statements. The capture can also have only a part of its list.
    FullList {
        calls: CallsWithoutEntry,
        costliest: Option<CostliestPart>,
    },
    /// The server keeps no text for what clients had prepared, so the list says nothing about it. `rest` is what the list
    /// lacks besides.
    WithoutPrepared {
        runs: Box<PreparedRuns>,
        rest: Option<Box<SourcePart>>,
    },
    /// Every row is there, and some lack a value that the server has.
    WithoutValue(UnreadValues),
    /// Nothing failed, and the source still doesn't show everything.
    Because(WhyPartial),
}

/// Why a source doesn't show everything although nothing failed.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum WhyPartial {
    /// Only what waited at the moment of the read.
    OneMoment,
    /// The server shows a running plan as it is right now.
    RunningPlan,
    /// Only what somebody asked about.
    OnlyAsked,
    /// What one copy of a database knows about the others.
    OneReplica,
    /// The server, or somebody who tidies up there, deletes old entries.
    KeptHistory,
    /// The server's own settings keep some entries out of its log.
    FilteredLog,
    /// The answer lacks something that such a server normally returns.
    LeftOut,
    /// The server doesn't say for every entry to which database it belongs.
    UnknownDatabase,
    /// The server doesn't say for every entry for which copies of the database it is.
    UnknownCopies,
    /// Nobody knows which server answered, and another one can answer the next time.
    UnknownServer,
    /// A request ended or went on to its next statement before it was read.
    RequestsGone,
    /// Culprit doesn't understand every entry.
    NotUnderstood,
    /// The entries are from before, and the server records no new ones now.
    NotRecording,
    /// A copy of the database has no entries, and nobody knows whether it would show those of its primary.
    PerhapsOnPrimary,
    /// Culprit didn't ask for a part, because the server had too much to do for it.
    TooCostly,
    /// Other members of the cluster have a part of it. They gave no complete answer now or a short while ago.
    SilentMembers,
}

impl WhyPartial {
    fn message(self, source: &str) -> crate::i18n::Message {
        match self {
            Self::OneMoment => crate::message!("collection.partial.one_moment", source = source),
            Self::RunningPlan => crate::message!("collection.partial.running_plan", source = source),
            Self::OnlyAsked => crate::message!("collection.partial.only_asked", source = source),
            Self::OneReplica => crate::message!("collection.partial.one_replica", source = source),
            Self::KeptHistory => crate::message!("collection.partial.kept_history", source = source),
            Self::FilteredLog => crate::message!("collection.partial.filtered_log", source = source),
            Self::LeftOut => crate::message!("collection.partial.left_out", source = source),
            Self::UnknownDatabase => crate::message!("collection.partial.unknown_database", source = source),
            Self::UnknownCopies => crate::message!("collection.partial.unknown_copies", source = source),
            Self::UnknownServer => crate::message!("collection.partial.unknown_server", source = source),
            Self::RequestsGone => crate::message!("collection.partial.requests_gone", source = source),
            Self::NotUnderstood => crate::message!("collection.partial.not_understood", source = source),
            Self::NotRecording => crate::message!("collection.partial.not_recording", source = source),
            Self::PerhapsOnPrimary => crate::message!("collection.partial.perhaps_on_primary", source = source),
            Self::TooCostly => crate::message!("collection.partial.too_costly", source = source),
            Self::SilentMembers => crate::message!("collection.partial.silent_members", source = source),
        }
    }
}

/// Why a list that is cut has these rows and no others.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum ChosenBy {
    /// The read looked at every row, and these come closest to their end.
    ClosestToEnd,
    /// The read looked only at those that used the most of their numbers since the server last reset its statistics. One
    /// that is nearly full can be missing if it was hardly used since then.
    MostUsed,
    /// The newest rows, and the newest one of each kind, however many of another kind are newer. So a kind without a row
    /// here has none at all.
    NewestOfEachKind,
}

/// How many rows are there without a value that the server has, and why. Each of these rows shows the value as unknown.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct UnreadValues {
    pub column: String,
    /// Another session had a lock on them, and the read doesn't wait until it's gone.
    pub locked: u32,
    /// The server had no place for the locks that the read needs for them.
    pub no_room: u32,
    /// The read had no more time, or no more statements, for them.
    pub too_many: u32,
}

impl UnreadValues {
    pub fn rows(&self) -> u32 {
        self.locked.saturating_add(self.no_room).saturating_add(self.too_many)
    }

    fn is_valid(&self, records: u32) -> bool {
        !self.column.is_empty() && self.rows() > 0 && self.rows() <= records
    }

    /// One sentence for each reason.
    pub fn message(&self, source: &str) -> crate::i18n::Message {
        let column = self.column.as_str();
        let locked = (self.locked > 0).then(|| {
            crate::message!("collection.unread_values.locked", rows = self.locked, source = source, column = column)
        });
        let no_room = (self.no_room > 0).then(|| {
            crate::message!("collection.unread_values.no_room", rows = self.no_room, source = source, column = column)
        });
        let too_many = (self.too_many > 0).then(|| {
            crate::message!("collection.unread_values.too_many", rows = self.too_many, source = source, column = column)
        });
        crate::i18n::Message::paragraph([locked, no_room, too_many].into_iter().flatten().collect())
    }
}

/// The other members of a cluster in which each one counts for itself, so that a read knows only the counts of the one that
/// answered.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct OtherMembers {
    pub listed: Vec<OtherMember>,
    /// Whether these are all that the cluster had. Otherwise nobody knows whose counts are missing.
    pub all_listed: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct OtherMember {
    /// What people call it.
    pub name: String,
    /// The source of the same read when this member answers it.
    pub source: String,
}

/// Which tables a list has that was read in several parts, one after the other. The tables can change in between.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = crate)]
pub enum ListedTables {
    /// All that there were at the end. The list also has rows of `gone`, which the server had no longer by then: whoever
    /// judges it leaves them out. Each is named the way its rows name it. That is a number where the server gives one, and
    /// otherwise the name, so a table with another name is gone as well, and the list also has it under the new one.
    Without { gone: Vec<String> },
    /// Everything about the first `read` of `of` tables. `stopped` says why the read went no further.
    First {
        #[ts(type = "number")]
        read: u64,
        #[ts(type = "number")]
        of: u64,
        stopped: CollectionStop,
    },
    /// So many of `of` tables were created, renamed or dropped meanwhile that the parts don't make one list.
    Changed {
        #[ts(type = "number")]
        changed: u64,
        #[ts(type = "number")]
        of: u64,
        /// How many may.
        #[ts(type = "number")]
        allowed: u64,
    },
}

impl ListedTables {
    /// Tables whose rows are in the capture and say nothing about the database any more.
    pub fn gone(&self) -> &[String] {
        match self {
            Self::Without { gone } => gone,
            Self::First { .. } | Self::Changed { .. } => &[],
        }
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::Without { gone } => !gone.is_empty() && gone.iter().all(|table| !table.is_empty()),
            Self::First { read, of, stopped } => {
                let is_limit = matches!(
                    stopped,
                    CollectionStop::TimedOut
                        | CollectionStop::RowLimit
                        | CollectionStop::ByteLimit
                        | CollectionStop::QueryLimit
                );
                is_limit && read < of
            }
            Self::Changed { changed, allowed, .. } => changed > allowed,
        }
    }

    /// None if the list has all that it should.
    fn message(&self, source: &str) -> Option<crate::i18n::Message> {
        let count = |tables: u64| crate::i18n::MessageValue::Count(tables as f64);
        Some(match self {
            Self::Without { .. } => return None,
            Self::First { read, of, stopped: CollectionStop::TimedOut } => {
                crate::message!("collection.tables_in_time", read = count(*read), of = count(*of), source = source)
            }
            Self::First { read, of, .. } => {
                crate::message!("collection.first_tables", read = count(*read), of = count(*of), source = source)
            }
            Self::Changed { changed, of, allowed } => crate::message!(
                "collection.tables_changed",
                changed = count(*changed),
                of = count(*of),
                allowed = count(*allowed),
                source = source
            ),
        })
    }
}

/// So many names of tables are kept that a list lacks.
const MOST_NAMES: usize = 1_000;
/// A sentence names so many of them. It counts the others.
const NAMED_IN_A_SENTENCE: usize = 5;

/// Tables that the server lists but couldn't open. Such a server reads the definition of a table from the table itself,
/// and that has to wait while another session changes it. A read doesn't wait for it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct UnopenedTables {
    #[ts(type = "number")]
    pub count: u64,
    /// The first ones by name. None if the server says only how many there were.
    pub names: Vec<String>,
}

impl UnopenedTables {
    pub fn new(count: u64, names: impl IntoIterator<Item = String>) -> Self {
        Self { count, names: names.into_iter().take(MOST_NAMES).collect() }
    }

    fn is_valid(&self) -> bool {
        self.count > 0
            && self.names.len() as u64 <= self.count
            && self.names.len() <= MOST_NAMES
            && self.names.iter().all(|table| !table.is_empty())
    }

    pub fn message(&self, source: &str) -> crate::i18n::Message {
        let count = crate::i18n::MessageValue::Count(self.count as f64);
        let named = &self.names[..self.names.len().min(NAMED_IN_A_SENTENCE)];
        let tables = crate::i18n::MessageValue::names(named);
        if named.is_empty() {
            crate::message!("collection.unopened_tables", count = count, source = source)
        } else if named.len() as u64 == self.count {
            crate::message!("collection.unopened_tables.named", count = count, source = source, tables = tables)
        } else {
            crate::message!("collection.unopened_tables.among", count = count, source = source, tables = tables)
        }
    }
}

/// Tables that a list has in lower case, while the database has them as somebody wrote them. If nobody can tell which table
/// a row is about, the list leaves it out: under its own spelling, it would look like a second table.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct UnmatchedTables {
    #[ts(type = "number")]
    count: u64,
    /// The first ones, as the list has them.
    names: Vec<String>,
    /// Why the read doesn't know the names of all tables. None if it does, and no single one fits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    unread: Option<UnreadAnswer>,
}

impl UnmatchedTables {
    /// `None` if there is no such table.
    pub fn of(tables: impl IntoIterator<Item = String>, unread: Option<UnreadAnswer>) -> Option<Self> {
        let mut tables = tables.into_iter();
        let names: Vec<_> = tables.by_ref().take(MOST_NAMES).collect();
        let count = (names.len() + tables.count()) as u64;
        (count > 0).then_some(Self { count, names, unread })
    }

    fn is_valid(&self) -> bool {
        self.names.len() as u64 == self.count.min(MOST_NAMES as u64)
            && self.names.iter().all(|table| !table.is_empty())
            && self.count > 0
            && self.unread.as_ref().is_none_or(UnreadAnswer::is_valid)
    }

    pub fn message(&self, source: &str) -> crate::i18n::Message {
        let count = crate::i18n::MessageValue::Count(self.count as f64);
        let named = &self.names[..self.names.len().min(NAMED_IN_A_SENTENCE)];
        let tables = crate::i18n::MessageValue::names(named);
        let left_out = if named.len() as u64 == self.count {
            crate::message!("collection.unmatched_tables.named", count = count, source = source, tables = tables)
        } else {
            crate::message!("collection.unmatched_tables.among", count = count, source = source, tables = tables)
        };
        let why = match &self.unread {
            Some(UnreadAnswer::Stopped(CollectionStop::RowLimit)) => {
                crate::message!("collection.unmatched_tables.too_many")
            }
            Some(unread) => unread.message(crate::message!("collection.unmatched_tables.unread")),
            None => crate::message!("collection.unmatched_tables.no_single_one"),
        };
        crate::i18n::Message::paragraph(vec![left_out, why])
    }
}

impl SourcePart {
    pub fn leaves_something_out(&self) -> bool {
        match self {
            Self::Tables(tables) => tables.gone().is_empty(),
            Self::Costliest(_)
            | Self::CostliestOfMore(_)
            | Self::FailureKinds(_)
            | Self::FirstRows { .. }
            | Self::Chosen { .. }
            | Self::NewestOfEachKind
            | Self::FirstBytes
            | Self::WithoutUnopened { .. }
            | Self::WithoutUnmatched { .. }
            | Self::UnknownRest
            | Self::WithoutValue(_)
            | Self::Because(_) => true,
            Self::FullList { calls, costliest } => costliest.is_some() || calls.leaves_something_out(),
            // Every statement that the server lists is there.
            Self::WithoutPrepared { rest, .. } => rest.as_deref().is_some_and(Self::leaves_something_out),
        }
    }
}

/// What a read left out of the files that a server writes its log to. It read everything else.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct UnreadFiles {
    /// Entries from before the start of the server. Nobody can say which of its earlier runs wrote them.
    #[ts(type = "number")]
    pub earlier_run: u64,
    /// Entries whose time doesn't say how it relates to UTC.
    #[ts(type = "number")]
    pub without_zone: u64,
    /// Entries that are too long, or that don't follow the format.
    #[ts(type = "number")]
    pub unreadable: u64,
    /// A file went, or somebody wrote over it, before the read came to its end.
    pub lost: bool,
    /// Files from before the first one that was read.
    pub older_files: bool,
    /// The server wrote more than one read takes, so the read went on at the newest entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub skipped: Option<SkippedEntries>,
}

/// The times of entries that no read took. An incident from this time can be missing, and a number over it is at least that.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct SkippedEntries {
    /// When the first of them was written. `None` if nobody knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub from: Option<UtcInstant>,
    /// When the entry after them was written. `None` if its time doesn't say how it relates to UTC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub until: Option<UtcInstant>,
}

impl SkippedEntries {
    fn is_valid(&self) -> bool {
        self.from.as_ref().zip(self.until.as_ref()).is_none_or(|(from, until)| from <= until)
    }

    /// The time over both. What is in between can have been read.
    fn and(self, other: Self) -> Self {
        let both =
            |one: Option<UtcInstant>, other: Option<UtcInstant>, choose: fn(UtcInstant, UtcInstant) -> UtcInstant| {
                one.zip(other).map(|(one, other)| choose(one, other))
            };
        Self { from: both(self.from, other.from, Ord::min), until: both(self.until, other.until, Ord::max) }
    }

    fn message(&self) -> crate::i18n::Message {
        let time = |time: &UtcInstant| crate::i18n::MessageValue::Timestamp(time.as_str().to_owned());
        match (&self.from, &self.until) {
            (Some(from), Some(until)) => {
                crate::message!("collection.unread_files.skipped", from = time(from), until = time(until))
            }
            (None, Some(until)) => crate::message!("collection.unread_files.skipped_before", until = time(until)),
            (_, None) => crate::message!("collection.unread_files.skipped_part"),
        }
    }
}

impl UnreadFiles {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The entries that the read found and couldn't use, because of how the log is written or how it is read. The next
    /// read can't use them either, so somebody has to change a setting. `None` if there were none of these.
    pub fn unusable(&self) -> Option<Self> {
        let Self { without_zone, unreadable, .. } = *self;
        (without_zone > 0 || unreadable > 0).then(|| Self { without_zone, unreadable, ..Self::default() })
    }

    /// The entries that no later read brings either: those of [`Self::unusable`], and those that were skipped. So nobody knows
    /// what was in them. `None` if there were none of these.
    pub fn missing_for_good(&self) -> Option<Self> {
        let left = Self { skipped: self.skipped.clone(), ..self.unusable().unwrap_or_default() };
        (!left.is_empty()).then_some(left)
    }

    /// What two reads left out.
    pub fn and(self, other: Self) -> Self {
        Self {
            earlier_run: self.earlier_run.saturating_add(other.earlier_run),
            without_zone: self.without_zone.saturating_add(other.without_zone),
            unreadable: self.unreadable.saturating_add(other.unreadable),
            lost: self.lost || other.lost,
            older_files: self.older_files || other.older_files,
            skipped: match (self.skipped, other.skipped) {
                (Some(one), Some(other)) => Some(one.and(other)),
                (one, other) => one.or(other),
            },
        }
    }

    pub fn message(&self) -> crate::i18n::Message {
        let count = |entries: u64| crate::i18n::MessageValue::Count(entries as f64);
        let some = |entries: u64| Some(entries).filter(|entries| *entries > 0).map(count);
        let parts = [
            some(self.earlier_run)
                .map(|entries| crate::message!("collection.unread_files.earlier_run", entries = entries)),
            some(self.without_zone)
                .map(|entries| crate::message!("collection.unread_files.without_zone", entries = entries)),
            some(self.unreadable)
                .map(|entries| crate::message!("collection.unread_files.unreadable", entries = entries)),
            self.lost.then(|| crate::message!("collection.unread_files.lost")),
            self.older_files.then(|| crate::message!("collection.unread_files.older")),
            self.skipped.as_ref().map(SkippedEntries::message),
        ];
        crate::i18n::Message::paragraph(parts.into_iter().flatten().collect())
    }
}

/// What a read left out of a log that is too long for it. It takes the newest entries first.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = crate)]
pub enum UnreadLog {
    /// The read goes back to this time, and there can be older entries.
    Before { time: String },
    /// The same on a server that doesn't say in which time zone it writes its times.
    BeforeOnTheServersClock { time: String },
    /// There was no time for the newest entries, and a later read gets them.
    Newest {
        /// A read had all of them last at this time.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        after: Option<String>,
        /// The read goes back to this time, and there can be older entries.
        #[serde(skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        before: Option<String>,
        /// The server doesn't find entries by their time the way Culprit expects, so each read gets less far.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        #[ts(as = "Option<bool>", optional)]
        not_by_time: bool,
    },
    /// The log is in files, and the read left a part of them out for another reason.
    Files(UnreadFiles),
}

impl UnreadLog {
    fn is_valid(&self) -> bool {
        let is_time = |time: &str| crate::time::canonical_time(time).is_ok();
        match self {
            Self::Before { time } => is_time(time),
            Self::BeforeOnTheServersClock { time } => crate::time::valid_local_time(time),
            Self::Newest { after, before, .. } => [after, before].into_iter().flatten().all(|time| is_time(time)),
            Self::Files(files) => !files.is_empty() && files.skipped.as_ref().is_none_or(SkippedEntries::is_valid),
        }
    }

    /// The time before which the read left out entries. There can be older ones.
    pub fn read_back_to(&self) -> crate::Result<Option<MomentTime>> {
        match self {
            Self::Before { time } => UtcInstant::parse(time).map(|time| Some(MomentTime::Utc(time))),
            Self::BeforeOnTheServersClock { time } => Ok(Some(MomentTime::OfServer(time.clone()))),
            Self::Newest { before, .. } => {
                before.as_deref().map(UtcInstant::parse).transpose().map(|time| time.map(MomentTime::Utc))
            }
            // What is missing can be of any time.
            Self::Files(_) => Ok(None),
        }
    }

    pub fn message(&self, source: &str) -> crate::i18n::Message {
        use crate::i18n::MessageValue;
        match self {
            Self::Before { time } | Self::BeforeOnTheServersClock { time } => {
                let clock = if matches!(self, Self::Before { .. }) { "utc" } else { "server" };
                let time = MessageValue::Timestamp(time.clone());
                crate::message!("collection.unread_log.before", clock = clock, source = source, time = time)
            }
            Self::Newest { after, before, not_by_time } => {
                let by_time = if *not_by_time { "no" } else { "yes" };
                let newest = match after.clone().map(MessageValue::Timestamp) {
                    Some(time) => {
                        crate::message!("collection.unread_log.newer", by_time = by_time, source = source, time = time)
                    }
                    None => crate::message!("collection.unread_log.newest", by_time = by_time, source = source),
                };
                match before.clone().map(|time| Self::Before { time }) {
                    Some(older) => crate::i18n::Message::sequence(vec![newest, older.message(source)], " "),
                    None => newest,
                }
            }
            Self::Files(files) => files.message(),
        }
    }
}

/// A list of locks that a read left alone, so it can't say when a wait for a lock began. The server can hold more locks
/// than one read may go through, and going through them holds up the other sessions.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = crate)]
pub struct UnreadLockWaits {
    #[ts(type = "number")]
    pub possible_locks: u64,
    #[ts(type = "number")]
    pub limit: u64,
}

impl UnreadLockWaits {
    pub fn message(&self) -> crate::i18n::Message {
        let count = |locks: u64| crate::i18n::MessageValue::Count(locks as f64);
        crate::message!(
            "collection.unread_lock_waits",
            possible = count(self.possible_locks),
            limit = count(self.limit)
        )
    }
}

/// What the login lacks where a source, or a part of it, stayed closed to it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = crate)]
pub enum MissingRight {
    Named {
        /// As the server calls it. One for each kind of platform on which it has another name, with these platforms.
        rights: Vec<String>,
    },
    /// The server refused, and the owner of the read has no right to name for it.
    NotKnown,
}

impl MissingRight {
    fn named(rights: &[impl Display]) -> Self {
        match rights {
            [] => Self::NotKnown,
            rights => Self::Named { rights: rights.iter().map(ToString::to_string).collect() },
        }
    }

    /// What the right is called on a server with these names. All its names if nobody said which server it is, or if the
    /// declaration has none for this one.
    fn here(rights: &[DeclaredRight], platforms: &[&str]) -> Self {
        match DeclaredRight::here(rights, platforms) {
            Some(here) => Self::named(&[here.right]),
            None => Self::named(rights),
        }
    }

    /// One of them is enough. `None` if the right isn't known.
    pub fn names(&self) -> Option<crate::i18n::MessageValue> {
        let Self::Named { rights } = self else { return None };
        Some(crate::i18n::MessageValue::names_or(rights))
    }

    /// `None` if the right isn't known. Whoever shows the source has words for that.
    fn message(&self) -> Option<crate::i18n::Message> {
        match self {
            Self::Named { rights } => {
                Some(SourceRefusal::MissingRight { rights: rights.clone(), every_read_asks: None }.message())
            }
            Self::NotKnown => None,
        }
    }

    fn is_valid(&self) -> bool {
        match self {
            Self::Named { rights } => !rights.is_empty() && rights.iter().all(|right| !right.is_empty()),
            Self::NotKnown => true,
        }
    }
}

/// What kept a source, or a part of it, from being read. A code alone names no right, so carry this instead of the code
/// from the read to its coverage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceFailure {
    code: ErrorCode,
    missing_right: Option<MissingRight>,
    time_limit_ms: Option<u32>,
    stopped: Option<CollectionStop>,
}

impl SourceFailure {
    /// The owner of the read knows that the login may not see everything. `rights` are those that it declares for this one
    /// source, not for its whole read, each a `DeclaredRight` or its name.
    pub fn missing(rights: &[impl Display]) -> Self {
        let right = Some(MissingRight::named(rights));
        Self { missing_right: right, ..ErrorCode::PermissionDenied.into() }
    }

    /// The server ended the statement of this one source at its time limit. The session goes on.
    pub fn not_in_time(limit: std::time::Duration) -> Self {
        Self { time_limit_ms: u32::try_from(limit.as_millis()).ok(), ..ErrorCode::Timeout.into() }
    }

    /// Other sources of the same read took the server so long that nobody asked for this one.
    pub fn after_slow_parts() -> Self {
        let stop = CollectionStop::AfterSlowPart;
        Self { stopped: Some(stop), ..stop.error().code.into() }
    }

    /// An error that names its right knows better than the declaration of the source. One that isn't about a right gets
    /// none.
    pub fn of(error: &Error, rights: &[impl Display]) -> Self {
        let refusal = error.diagnostic().and_then(|diagnostic| diagnostic.refusal.as_ref());
        match refusal {
            Some(SourceRefusal::MissingRight { rights, .. }) => {
                Self { missing_right: Some(MissingRight::Named { rights: rights.clone() }), ..error.code.into() }
            }
            None if error.is_about_a_right() => Self::missing(rights),
            _ => error.code.into(),
        }
    }

    /// For an owner that has only the code, and knows that the server refuses this source for want of a right alone.
    pub fn coded(code: ErrorCode, rights: &[impl Display]) -> Self {
        if code == ErrorCode::PermissionDenied { Self::missing(rights) } else { code.into() }
    }

    pub fn code(&self) -> ErrorCode {
        self.code
    }
}

impl From<ErrorCode> for SourceFailure {
    fn from(code: ErrorCode) -> Self {
        let missing_right = (code == ErrorCode::PermissionDenied).then_some(MissingRight::NotKnown);
        Self { code, missing_right, time_limit_ms: None, stopped: None }
    }
}

/// Why an extra question of a read has no answer. The rest of the read is complete.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = crate)]
pub enum UnreadAnswer {
    Stopped(CollectionStop),
    /// The server is healthy and doesn't answer this question, for example because the login lacks a right.
    Refused(Box<SourceRefusal>),
    /// Nobody asked this time, because of how the question ended before. It is asked again from `until` on.
    Rests {
        after: Box<UnreadAnswer>,
        until: UtcInstant,
    },
}

impl UnreadAnswer {
    pub fn because_of(error: &Error) -> Self {
        let refusal = error.diagnostic().and_then(|diagnostic| diagnostic.refusal.clone());
        refusal.map_or_else(
            || Self::Stopped(CollectionStop::from_error(error)),
            |refusal| Self::Refused(Box::new(refusal)),
        )
    }

    /// `unknown` says what nobody knows without the answer.
    fn message(&self, unknown: crate::i18n::Message) -> crate::i18n::Message {
        crate::i18n::Message::paragraph([unknown].into_iter().chain(self.reasons()).collect())
    }

    fn reasons(&self) -> impl Iterator<Item = crate::i18n::Message> {
        let rests = match self {
            Self::Rests { until, .. } => {
                let until = crate::i18n::MessageValue::Timestamp(until.as_str().to_owned());
                Some(crate::message!("collection.question_rests", until = until))
            }
            Self::Stopped(_) | Self::Refused(_) => None,
        };
        rests.into_iter().chain([self.reason()])
    }

    fn reason(&self) -> crate::i18n::Message {
        match self {
            Self::Stopped(stopped) => stopped.message(),
            Self::Refused(refusal) => refusal.message(),
            Self::Rests { after, .. } => after.reason(),
        }
    }

    /// A question rests because of an answer, never because of another rest.
    fn is_valid(&self) -> bool {
        !matches!(self, Self::Rests { after, .. } if matches!(**after, Self::Rests { .. }))
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct StateSourceCoverage {
    pub source: String,
    pub state: SourceState,
    pub records: u32,
    pub complete_scope: bool,
    pub error_code: Option<ErrorCode>,
    /// Set whenever `error_code` is `PermissionDenied`, also if nobody knows which right it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub missing_right: Option<MissingRight>,
    /// How long the statement of this source was allowed to take. Set when it wasn't through by then, so there are no rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub time_limit_ms: Option<u32>,
    pub stopped: Option<CollectionStop>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<UnreadCount>>", optional)]
    pub unread_counts: Vec<UnreadCount>,
    /// Set when the capture has only the entries that cost the server the most.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub costliest: Option<CostliestPart>,
    /// Set when the capture has only the most frequent kinds of failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub failure_kinds: Option<FailureKindsPart>,
    /// Set when the server's list of statements was full.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub calls_without_entry: Option<CallsWithoutEntry>,
    /// Set when clients ran statements that they had prepared, and the server keeps no text for those.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub prepared_runs: Option<Box<PreparedRuns>>,
    /// Set when the source answered, but with something that the reader couldn't use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub refused: Option<RefusedAnswer>,
    /// Set when the capture doesn't have the whole log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unread_log: Option<Box<UnreadLog>>,
    /// Set when sessions wait for a lock and the capture doesn't know since when.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unread_lock_waits: Option<UnreadLockWaits>,
    /// Set when the source has its rows, but nobody can tell which server process they came from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unplaced: Option<UnplacedAnswer>,
    /// Set when the server hides when it was started, and its sessions can still be followed from one read to the next. All
    /// rows are there, unlike with `unplaced`. It's rare, so it doesn't make every value larger that holds a coverage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub hidden_start: Option<Box<HiddenStart>>,
    /// Why nobody knows for whom some of the sessions wait that wait for a lock: one reason for each question without an
    /// answer. The other rows are complete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<UnreadAnswer>>", optional)]
    pub unread_blockers: Vec<UnreadAnswer>,
    /// Set when the server doesn't show which transactions the sessions have open. The other rows are complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unread_transactions: Option<UnreadAnswer>,
    /// Set when requests run for long, and the server doesn't show whether they wait for their client or which application
    /// that is. The rows are complete otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unread_client_waits: Option<UnreadAnswer>,
    /// Set when requests wait for memory for their queries, and the rows don't show everybody who had it. They are
    /// complete otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub query_memory: Option<QueryMemoryGap>,
    /// Set when the read that asks for the SQL of statements ended early. The other rows are complete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unread_texts: Option<UnreadAnswer>,
    /// Set when the server doesn't show how often it used the indexes in the rows. The rows are complete otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unread_use: Option<UnreadAnswer>,
    /// Set when the server leaves out rows for a login without this right and says nothing, and nobody knows whether this
    /// login has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unproven_right: Option<String>,
    /// Set when the statement that read this source and others ended early, and nobody knows whether this one has more.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub unknown_rest: bool,
    /// Another read has these rows, so this one didn't ask for them. It's rare, so it takes little room in every coverage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub read_by: Option<Box<str>>,
    /// Set when nothing failed and the source still doesn't show everything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub why_partial: Option<WhyPartial>,
    /// When the server that answered was started, by its own clock. Set where a later read has to know whether it's still
    /// the same process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub server_started_at: Option<UtcInstant>,
    /// How many rows the source has. Set when the capture has only the first ones and the server counted all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub all_rows: Option<u64>,
    /// Set when the copy of the database that answered is the only one that takes writes. An engine says it only if there is
    /// never a second one, so that no other copy took them at that time.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub only_writer: bool,
    /// Set when the connection asks for a read-only replica, and the server gave it the copy that takes the writes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub not_a_replica: bool,
    /// Set when a list that was read in several parts lacks tables, or has some that were gone at its end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub tables: Option<ListedTables>,
    /// Set when the server couldn't open some of the tables that it lists. The source says nothing about them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unopened_tables: Option<UnopenedTables>,
    /// Set when the capture lacks the rows of some tables, because nobody could tell which ones they are. In a box like
    /// `hidden_start`, because it's as rare.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unmatched_tables: Option<Box<UnmatchedTables>>,
    /// Set when the rows have counts that each member of the cluster keeps for itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub other_members: Option<OtherMembers>,
    /// Set when some of the rows lack a value that the server has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub unread_values: Option<UnreadValues>,
    /// How the rows were chosen, if the source has more and the read didn't just take the first ones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub chosen_by: Option<ChosenBy>,
}

// Every report of a read has a coverage, and without optimization each function on the way from the read to the queue keeps
// copies of it on its stack. A thread has 2 MB, and the collector's simulations were at that limit once. So what is rarely
// set belongs in a box, like `hidden_start`.
const _: () = assert!(size_of::<StateSourceCoverage>() <= 896, "put what is rarely set into a box");

impl StateSourceCoverage {
    /// Many servers only say for how long they have run, so that two reads would calculate two times that are a little
    /// apart. The start of the second is the same for both.
    pub fn with_server_start(mut self, at: Option<UtcInstant>) -> Self {
        self.server_started_at = at.and_then(|at| UtcInstant::from_millis(at.millis().div_euclid(1000) * 1000).ok());
        self
    }

    pub fn from_only_writer(self, only_writer: bool) -> Self {
        Self { only_writer, ..self }
    }

    pub fn with_not_a_replica(self, not_a_replica: bool) -> Self {
        Self { not_a_replica, ..self }
    }

    /// What the source did deliver stays.
    pub fn failure(&self) -> Option<SourceFailure> {
        let (missing_right, time_limit_ms) = (self.missing_right.clone(), self.time_limit_ms);
        let stopped = self.stopped.filter(|stop| *stop == CollectionStop::AfterSlowPart);
        self.error_code.map(|code| SourceFailure { code, missing_right, time_limit_ms, stopped })
    }

    /// Rows that aren't all, or that nobody can say it of. A source without an answer stays what it is.
    fn cut_short(&mut self) {
        if matches!(self.state, SourceState::Collected | SourceState::Empty) {
            (self.state, self.complete_scope) = (SourceState::Partial, false);
        }
    }

    /// The source is partial, and `why` is what it says if nothing else explains that.
    pub fn partial_at_least(mut self, why: WhyPartial) -> Self {
        self.cut_short();
        if self.lacks_rows_without_a_reason() {
            self.why_partial = Some(why);
        }
        self
    }

    /// With rows and a failure, the source is partial.
    pub fn with_failure(mut self, failure: Option<SourceFailure>) -> Self {
        if failure.is_some() {
            self.cut_short();
        }
        self.time_limit_ms = failure.as_ref().and_then(|failure| failure.time_limit_ms);
        let (code, right) = failure.map(|failure| (failure.code, failure.missing_right)).unzip();
        (self.error_code, self.missing_right) = (code, right.flatten());
        self
    }

    /// The server may have left out rows of this source and said nothing.
    pub fn without_hidden(mut self, hidden: Option<HiddenRows>) -> Self {
        let Some(hidden) = hidden.filter(|_| self.state != SourceState::Unavailable) else { return self };
        (self.state, self.complete_scope) = (SourceState::Partial, false);
        let told = self.with_unproven_right(hidden.unproven_right());
        if told.error_code.is_none() { told.with_failure(hidden.failure()) } else { told }
    }

    /// The rows are complete, only the SQL of some statements isn't there.
    pub fn with_unread_texts(mut self, unread: Option<UnreadAnswer>) -> Self {
        self.unread_texts = unread;
        self
    }

    /// Every index is there, only how often it was used isn't.
    pub fn with_unread_use(self, unread: Option<UnreadAnswer>) -> Self {
        Self { unread_use: unread, ..self }
    }

    /// Every row is there, only what the other members counted isn't.
    pub fn with_other_members(self, other_members: Option<OtherMembers>) -> Self {
        Self { other_members, ..self }
    }

    /// See [`HiddenRows::unproven_right`].
    pub fn with_unproven_right(mut self, right: Option<&str>) -> Self {
        if right.is_some() {
            self.cut_short();
        }
        self.unproven_right = right.map(str::to_owned);
        self
    }

    /// Every row is there, but nobody knows which run of the server they are from. So the source is partial.
    pub fn with_unplaced(mut self, unplaced: Option<UnplacedAnswer>) -> Self {
        if unplaced.is_some() {
            self.cut_short();
        }
        Self { unplaced, ..self }
    }

    /// The same source if the server hides which run of it answered. Its rows count for their own time, and nobody can
    /// compare them with another answer. So it isn't complete, and it says what is hidden.
    pub fn of_unknown_run(mut self, hidden: Option<&UnplacedAnswer>) -> Self {
        let answered = matches!(self.state, SourceState::Collected | SourceState::Empty | SourceState::Partial);
        if let Some(hidden) = hidden.filter(|_| answered) {
            self.cut_short();
            self.unplaced = Some(hidden.clone());
        }
        self
    }

    /// Every row is there. Only the start of the server isn't, see [`HiddenStart`].
    pub fn with_hidden_start(self, hidden_start: Option<HiddenStart>) -> Self {
        Self { hidden_start: hidden_start.map(Box::new), ..self }
    }

    /// What the server didn't say about who it is or which run of it answered.
    pub fn hidden_from(&self) -> Option<&UnplacedAnswer> {
        self.unplaced.as_ref().or(self.hidden_start.as_ref().map(|start| &start.answer))
    }

    /// Every session is there, only the start of its wait isn't.
    pub fn with_unread_lock_waits(mut self, unread: Option<UnreadLockWaits>) -> Self {
        self.unread_lock_waits = unread;
        self
    }

    /// Every session is there, only whom those that wait for a lock wait for isn't.
    pub fn with_unread_blockers(mut self, unread: impl IntoIterator<Item = UnreadAnswer>) -> Self {
        self.unread_blockers = unread.into_iter().collect();
        self
    }

    /// Every session is there, only which transaction it has open, since when and how much it has written isn't.
    pub fn with_unread_transactions(mut self, unread: Option<UnreadAnswer>) -> Self {
        self.unread_transactions = unread;
        self
    }

    /// Every session is there, only whether it waits for its client or which application that is isn't.
    pub fn with_unread_client_waits(mut self, unread: Option<UnreadAnswer>) -> Self {
        self.unread_client_waits = unread;
        self
    }

    pub fn unread_client_waits_message(&self) -> Option<crate::i18n::Message> {
        let unread = self.unread_client_waits.as_ref()?;
        Some(unread.message(crate::message!("collection.unread_client_waits")))
    }

    pub fn unread_blockers_message(&self) -> Option<crate::i18n::Message> {
        let reasons = self.unread_blockers.iter().flat_map(UnreadAnswer::reasons);
        let unknown = crate::message!("collection.unread_blockers");
        (!self.unread_blockers.is_empty())
            .then(|| crate::i18n::Message::paragraph(std::iter::once(unknown).chain(reasons).collect()))
    }

    pub fn unread_use_message(&self) -> Option<crate::i18n::Message> {
        let unread = self.unread_use.as_ref()?;
        Some(unread.message(crate::message!("collection.unread_use")))
    }

    /// Every session is there, only some of those who had the memory for queries aren't among them.
    pub fn with_query_memory(mut self, gap: Option<QueryMemoryGap>) -> Self {
        self.query_memory = gap;
        self
    }

    pub fn unread_transactions_message(&self) -> Option<crate::i18n::Message> {
        let unread = self.unread_transactions.as_ref()?;
        Some(unread.message(crate::message!("collection.unread_transactions")))
    }

    /// A log that wasn't read to its beginning can't establish that something didn't happen.
    pub fn with_unread_log(mut self, unread: Option<UnreadLog>) -> Self {
        if unread.is_some() {
            self.cut_short();
        }
        self.unread_log = unread.map(Box::new);
        self
    }

    /// The entries of a server's log that the read couldn't use until somebody changes a setting.
    pub fn unusable_entries(&self) -> Option<UnreadFiles> {
        self.unread_files()?.unusable()
    }

    /// What the read left out of the files of a log.
    pub fn unread_files(&self) -> Option<&UnreadFiles> {
        match self.unread_log.as_deref()? {
            UnreadLog::Files(files) => Some(files),
            UnreadLog::Before { .. } | UnreadLog::BeforeOnTheServersClock { .. } | UnreadLog::Newest { .. } => None,
        }
    }

    /// What `error` says about the answer that kept this source from being read.
    pub fn with_refused_answer(mut self, error: &Error) -> Self {
        self.refused = error.refused_answer().cloned();
        self
    }

    /// A part can't establish that the source doesn't have something.
    pub fn with_part(mut self, part: Option<SourcePart>) -> Self {
        if part.as_ref().is_some_and(SourcePart::leaves_something_out) {
            self.cut_short();
        }
        self.unknown_rest = part == Some(SourcePart::UnknownRest);
        self.failure_kinds = match part {
            Some(SourcePart::FailureKinds(part)) => Some(part),
            _ => None,
        };
        (self.all_rows, self.chosen_by, self.tables) = (None, None, None);
        (self.unopened_tables, self.unmatched_tables, self.unread_values) = (None, None, None);
        self.prepared_runs = None;
        (self.costliest, self.calls_without_entry) = match part {
            Some(SourcePart::Costliest(part)) => (Some(part), None),
            Some(SourcePart::CostliestOfMore(part)) => {
                self.stopped = Some(CollectionStop::RowLimit);
                (Some(part), None)
            }
            Some(SourcePart::FullList { calls, costliest }) => (costliest, Some(calls)),
            Some(SourcePart::FirstRows { of }) => {
                self.stopped = Some(CollectionStop::RowLimit);
                self.all_rows = of;
                (None, None)
            }
            Some(SourcePart::Chosen { of, by }) => {
                self.stopped = Some(CollectionStop::RowLimit);
                (self.all_rows, self.chosen_by) = (Some(of), Some(by));
                (None, None)
            }
            Some(SourcePart::NewestOfEachKind) => {
                self.stopped = Some(CollectionStop::RowLimit);
                self.chosen_by = Some(ChosenBy::NewestOfEachKind);
                (None, None)
            }
            Some(SourcePart::FirstBytes) => {
                self.stopped = Some(CollectionStop::ByteLimit);
                (None, None)
            }
            Some(SourcePart::Tables(tables)) => {
                self.tables = Some(tables);
                (None, None)
            }
            Some(SourcePart::WithoutUnopened { tables, rest }) => {
                self = self.with_part(rest.map(|rest| *rest));
                (self.state, self.complete_scope) = (SourceState::Partial, false);
                self.unopened_tables = Some(tables);
                return self;
            }
            Some(SourcePart::WithoutUnmatched { tables, rest }) => {
                self = self.with_part(rest.map(|rest| *rest));
                (self.state, self.complete_scope) = (SourceState::Partial, false);
                self.unmatched_tables = Some(tables);
                return self;
            }
            Some(SourcePart::WithoutPrepared { runs, rest }) => {
                self = self.with_part(rest.map(|rest| *rest));
                self.prepared_runs = Some(runs);
                return self;
            }
            Some(SourcePart::WithoutValue(values)) => {
                self.unread_values = Some(values);
                (None, None)
            }
            Some(SourcePart::Because(why)) => {
                self.why_partial = Some(why);
                (None, None)
            }
            Some(SourcePart::FailureKinds(_) | SourcePart::UnknownRest) | None => (None, None),
        };
        self
    }

    /// Rows that aren't all, although nothing failed. Nobody may conclude from them that something isn't there.
    pub fn partial(source: String, records: u32, why: WhyPartial) -> Self {
        Self::collected(source, records).with_part(Some(SourcePart::Because(why)))
    }

    /// A source without some of its rows can't establish absence.
    pub fn with_unread_counts(mut self, counts: Vec<UnreadCount>) -> Self {
        if counts.iter().any(|count| count.rows_left_out) {
            self.cut_short();
        }
        self.unread_counts = counts;
        self
    }

    pub fn unread_counts_message(&self) -> Option<crate::i18n::Message> {
        let messages = self.unread_counts.iter().map(|count| count.message(&self.source)).collect::<Vec<_>>();
        (!messages.is_empty()).then(|| crate::i18n::Message::paragraph(messages))
    }

    /// What this source lacks although the capture ended in good order.
    pub fn missing_rows_message(&self) -> Option<crate::i18n::Message> {
        let rest = self.unknown_rest.then(|| crate::message!("collection.unknown_rest", source = self.source.as_str()));
        let why_partial = self.why_partial.map(|why| why.message(&self.source));
        let source = self.source.as_str();
        let read_by =
            self.read_by.as_deref().map(|read| crate::message!("collection.read_by", source = source, read = read));
        let costliest = self.costliest.map(|part| part.message(&self.source, self.has_more_than_listed()));
        let failure_kinds = self.failure_kinds.map(|part| part.message(&self.source));
        let tables = self.tables.as_ref().and_then(|tables| tables.message(&self.source));
        let unopened = self.unopened_tables.as_ref().map(|tables| tables.message(&self.source));
        let unmatched = self.unmatched_tables.as_ref().map(|tables| tables.message(&self.source));
        let without_entry = self.calls_without_entry.map(|calls| calls.message(&self.source));
        let prepared = self.prepared_runs.as_ref().map(|runs| runs.message());
        let log = self.unread_log.as_ref().map(|log| log.message(&self.source));
        let refused = self.refused.as_ref().map(RefusedAnswer::message);
        let waits = self.unread_lock_waits.as_ref().map(UnreadLockWaits::message);
        let blockers = self.unread_blockers_message();
        let transactions = self.unread_transactions_message();
        let applications = self.unread_client_waits_message();
        // The sentence about the costliest already says how many are missing.
        let memory = self.query_memory.as_ref().filter(|_| self.costliest.is_none());
        let memory = memory.and_then(|gap| gap.message(None));
        let texts = self.unread_texts.as_ref();
        let texts = texts.map(|unread| unread.message(crate::message!("collection.unread_texts")));
        let index_use = self.unread_use_message();
        let unplaced = self.unplaced.as_ref().map(UnplacedAnswer::message);
        let unplaced = unplaced.or_else(|| self.hidden_start.as_deref().map(HiddenStart::message));
        let placed = self.unplaced.as_ref().is_none_or(|answer| answer.right.is_none());
        // Rows of an unknown server already say which right would show it.
        let right = self.missing_right.as_ref().filter(|_| placed).and_then(MissingRight::message);
        let unproven =
            self.unproven_right.as_deref().map(|right| closed::not_proven(right, self.source.as_str().into()));
        let counts = self.unread_counts_message();
        let late = self.not_in_time_message();
        let another_copy = self.not_a_replica.then(|| crate::message!("collection.not_a_replica"));
        let values = self.unread_values.as_ref().map(|values| values.message(&self.source));
        let of_sessions = [waits, blockers, transactions, applications, memory, texts, index_use, unplaced];
        let of_rows = [
            rest,
            read_by,
            why_partial,
            costliest,
            failure_kinds,
            tables,
            unopened,
            unmatched,
            without_entry,
            prepared,
            log,
            counts,
            values,
            refused,
            right,
            unproven,
            late,
        ];
        let known = [another_copy].into_iter().chain(of_rows).chain(of_sessions);
        let messages = known.flatten().collect::<Vec<_>>();
        (!messages.is_empty()).then(|| crate::i18n::Message::paragraph(messages))
    }

    /// Why a limit ended the list before its last row, so that no check judges it. None if it isn't such a list.
    pub fn cut_message(&self) -> Option<crate::i18n::Message> {
        let has_first_tables = matches!(self.tables, Some(ListedTables::First { .. }));
        if self.state != SourceState::Partial || !(self.stopped.is_some() || has_first_tables) {
            return None;
        }
        self.missing_rows_message().or_else(|| self.first_rows_message())
    }

    /// Whether the list of the entries, from which the costliest were taken, ended at its own limit.
    pub fn has_more_than_listed(&self) -> bool {
        self.costliest.is_some() && self.stopped == Some(CollectionStop::RowLimit)
    }

    /// What a source that ended at a limit of rows or bytes says about the rows that it lacks, unless it knows more about
    /// them.
    pub fn first_rows_message(&self) -> Option<crate::i18n::Message> {
        if self.costliest.is_some()
            || self.failure_kinds.is_some()
            || self.unread_log.is_some()
            || !self.unread_counts.is_empty()
        {
            return None;
        }
        let stop = self.stopped.filter(|_| self.state == SourceState::Partial)?;
        let (source, rows) = (self.source.as_str(), self.records as usize);
        Some(match (stop, self.all_rows) {
            (CollectionStop::RowLimit | CollectionStop::ByteLimit, _) if rows == 0 => stop.message(),
            (CollectionStop::RowLimit | CollectionStop::ByteLimit, Some(all)) => {
                let all = all as usize;
                match self.chosen_by {
                    None | Some(ChosenBy::NewestOfEachKind) => {
                        crate::message!("collection.more_rows_of", rows = rows, all = all, source = source)
                    }
                    Some(ChosenBy::ClosestToEnd) => {
                        crate::message!(
                            "collection.more_rows_of.closest_to_end",
                            rows = rows,
                            all = all,
                            source = source
                        )
                    }
                    Some(ChosenBy::MostUsed) => {
                        crate::message!("collection.more_rows_of.most_used", rows = rows, all = all, source = source)
                    }
                }
            }
            (CollectionStop::RowLimit | CollectionStop::ByteLimit, None) => match self.chosen_by {
                Some(ChosenBy::NewestOfEachKind) => {
                    crate::message!("collection.more_rows.newest_of_each_kind", rows = rows, source = source)
                }
                _ => crate::message!("collection.more_rows", rows = rows, source = source),
            },
            _ => return None,
        })
    }

    fn not_in_time_message(&self) -> Option<crate::i18n::Message> {
        let limit = crate::i18n::MessageValue::Duration(f64::from(self.time_limit_ms?));
        Some(crate::message!("collection.not_in_time", source = self.source.as_str(), limit = limit))
    }

    /// The refused answer says the most, then the right that somebody can grant. A recorded stop is more specific than the
    /// error accompanying it.
    pub fn failure_message(
        &self,
        on_error: impl FnOnce(ErrorCode) -> crate::i18n::Message,
    ) -> Option<crate::i18n::Message> {
        let refused = self.refused.as_ref().map(RefusedAnswer::message);
        let right = || self.missing_right.as_ref().and_then(MissingRight::message);
        refused
            .or_else(right)
            .or_else(|| self.not_in_time_message())
            .or_else(|| self.stopped.map(CollectionStop::message))
            .or_else(|| self.error_code.map(on_error))
    }

    pub fn source_id(&self) -> crate::Result<SourceId> {
        SourceId::parse(&self.source)
    }

    /// A source that has everything. What it lacks is added together with its reason.
    pub fn collected(source: String, records: u32) -> Self {
        let state = if records == 0 { SourceState::Empty } else { SourceState::Collected };
        Self { records, complete_scope: true, ..Self::without_rows(source, state) }
    }

    /// Only a test may leave out why something is missing.
    #[cfg(any(test, feature = "test-support"))]
    pub fn observed(source: String, records: u32, complete_scope: bool) -> Self {
        let mut read = Self::collected(source, records);
        if !complete_scope {
            read.cut_short();
        }
        read
    }

    /// Without any rows of the source, for a reason that `state` names.
    fn without_rows(source: String, state: SourceState) -> Self {
        Self {
            source,
            state,
            records: 0,
            complete_scope: false,
            error_code: None,
            missing_right: None,
            time_limit_ms: None,
            stopped: None,
            unread_counts: Vec::new(),
            costliest: None,
            failure_kinds: None,
            calls_without_entry: None,
            prepared_runs: None,
            refused: None,
            unread_log: None,
            unread_lock_waits: None,
            unplaced: None,
            hidden_start: None,
            unread_blockers: Vec::new(),
            unread_transactions: None,
            unread_client_waits: None,
            query_memory: None,
            unread_texts: None,
            unread_use: None,
            unproven_right: None,
            unknown_rest: false,
            read_by: None,
            why_partial: None,
            server_started_at: None,
            all_rows: None,
            only_writer: false,
            not_a_replica: false,
            tables: None,
            unopened_tables: None,
            unmatched_tables: None,
            other_members: None,
            unread_values: None,
            chosen_by: None,
        }
    }
    /// A source that this read doesn't ask for, because `read` has its rows.
    pub fn read_elsewhere(source: String, read: &str) -> Self {
        Self { read_by: Some(read.into()), ..Self::unavailable(source, ErrorCode::Unsupported, None) }
    }

    pub fn unavailable(source: String, failure: impl Into<SourceFailure>, stopped: Option<CollectionStop>) -> Self {
        let failure = failure.into();
        let stopped = stopped.or(failure.stopped);
        let unread = Self { stopped, ..Self::without_rows(source, SourceState::Unavailable) };
        unread.with_failure(Some(failure))
    }
    pub fn not_applicable(source: String) -> Self {
        Self::without_rows(source, SourceState::NotApplicable)
    }
    /// A stopped source may have produced no rows. A partial read can supply a point only
    /// when the original coverage declares at least one.
    pub fn admits_row(&self) -> bool {
        self.records > 0 && self.is_valid()
    }

    /// Only an uninterrupted inventory can establish absence, including a measured empty set.
    pub fn fully_observed(&self) -> bool {
        self.complete_scope && self.error_code.is_none() && self.stopped.is_none() && self.is_valid()
    }

    /// Whether something is missing without a word about it. People would then take what is there for everything.
    pub fn lacks_rows_without_a_reason(&self) -> bool {
        let is_short = matches!(self.state, SourceState::Partial | SourceState::Unavailable);
        let has_a_reason =
            self.error_code.is_some() || self.first_rows_message().is_some() || self.missing_rows_message().is_some();
        is_short && !has_a_reason
    }

    pub fn is_valid(&self) -> bool {
        let observed = match self.state {
            SourceState::Collected => self.records > 0 && self.complete_scope,
            SourceState::Empty => self.records == 0 && self.complete_scope,
            SourceState::Partial => !self.complete_scope,
            SourceState::Unavailable | SourceState::NotApplicable => self.records == 0 && !self.complete_scope,
        };
        crate::ids::valid_evidence_key(&self.source)
            && observed
            && self.records <= 100_000
            && self.unread_counts_are_valid()
            && self
                .missing_right
                .as_ref()
                .is_none_or(|right| self.error_code == Some(ErrorCode::PermissionDenied) && right.is_valid())
            && self.unproven_right.as_ref().is_none_or(|right| self.state == SourceState::Partial && !right.is_empty())
            && self.time_limit_ms.is_none_or(|limit| {
                limit > 0 && self.state == SourceState::Unavailable && self.error_code == Some(ErrorCode::Timeout)
            })
            && self.costliest.is_none_or(|part| {
                let leaves_out = part.read < part.of || part.read == part.of && self.has_more_than_listed();
                self.state == SourceState::Partial && leaves_out
            })
            && self.failure_kinds.is_none_or(|part| self.state == SourceState::Partial && part.is_valid())
            && self.calls_without_entry.is_none_or(|calls| {
                calls.is_valid() && (self.state == SourceState::Partial || !calls.leaves_something_out())
            })
            && self.prepared_runs.as_ref().is_none_or(|runs| self.state != SourceState::Unavailable && runs.is_valid())
            && (self.refused.is_none() || self.state == SourceState::Unavailable)
            && self.unread_log.as_ref().is_none_or(|log| self.state == SourceState::Partial && log.is_valid())
            && self
                .unread_lock_waits
                .as_ref()
                .is_none_or(|locks| self.records > 0 && locks.possible_locks > locks.limit)
            && self.unplaced.as_ref().is_none_or(|answer| self.state == SourceState::Partial && answer.is_valid())
            && self
                .hidden_start
                .as_ref()
                .is_none_or(|start| self.unplaced.is_none() && self.server_started_at.is_none() && start.is_valid())
            && [&self.unread_transactions, &self.unread_client_waits, &self.unread_texts, &self.unread_use]
                .into_iter()
                .flatten()
                .chain(&self.unread_blockers)
                .all(|unread| self.records > 0 && unread.is_valid())
            && self.query_memory.as_ref().is_none_or(|gap| self.records > 0 && gap.is_valid())
            && (!(self.unknown_rest || self.why_partial.is_some()) || self.state == SourceState::Partial)
            && self.read_by.as_ref().is_none_or(|read| self.state == SourceState::Unavailable && !read.is_empty())
            && self.all_rows.is_none_or(|all| self.state == SourceState::Partial && all > self.records.into())
            && match self.chosen_by {
                None => true,
                Some(ChosenBy::ClosestToEnd | ChosenBy::MostUsed) => self.all_rows.is_some(),
                Some(ChosenBy::NewestOfEachKind) => {
                    self.all_rows.is_none() && self.stopped == Some(CollectionStop::RowLimit)
                }
            }
            && self.tables.as_ref().is_none_or(|tables| {
                tables.is_valid() && (self.state == SourceState::Partial || !tables.gone().is_empty())
            })
            && self
                .unopened_tables
                .as_ref()
                .is_none_or(|tables| self.state == SourceState::Partial && tables.is_valid())
            && self
                .unmatched_tables
                .as_ref()
                .is_none_or(|tables| self.state == SourceState::Partial && tables.is_valid())
            && self
                .unread_values
                .as_ref()
                .is_none_or(|values| self.state == SourceState::Partial && values.is_valid(self.records))
    }

    fn unread_counts_are_valid(&self) -> bool {
        let mut seen = std::collections::BTreeSet::new();
        self.unread_counts.iter().all(|count| {
            count.rows > 0
                && !count.column.is_empty()
                && seen.insert((&count.column, count.rows_left_out))
                && if count.rows_left_out { self.state == SourceState::Partial } else { count.rows <= self.records }
        })
    }
}

impl SourceState {
    /// A warehouse gap cannot turn a refusal or an inapplicable source into a measurement.
    pub fn has_read_gap(self, read_complete: bool) -> bool {
        !read_complete && matches!(self, Self::Collected | Self::Empty | Self::Partial)
    }

    /// The caller has already checked the native population against the original receipt.
    pub fn recorded_outcome(self, source: SourceId, read_complete: bool) -> SourceOutcome {
        let missing = self.has_read_gap(read_complete);
        SourceOutcome {
            source,
            state: if missing { Self::Partial } else { self },
            reason: missing
                .then(|| crate::LocalizedText::new(crate::message!("engine.collected_resources.incomplete_read"))),
        }
    }
}

/// One read qualification policy for authenticated archive selections and original local snapshots.
pub fn read_outcome(coverage: &StateSourceCoverage, rows: usize, read_complete: bool) -> crate::Result<SourceOutcome> {
    if rows > coverage.records as usize {
        return Err(crate::locate_error!(crate::error_detail::DeliveryProblem::Integrity.error()));
    }
    let mut outcome =
        coverage.state.recorded_outcome(coverage.source_id()?, read_complete && rows == coverage.records as usize);
    if outcome.reason.is_none() {
        let known = [coverage.first_rows_message(), coverage.missing_rows_message()];
        let messages = known.into_iter().flatten().collect::<Vec<_>>();
        outcome.reason =
            (!messages.is_empty()).then(|| crate::LocalizedText::new(crate::i18n::Message::paragraph(messages)));
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unread_point_is_partial_while_observed_empty_and_denied_stay_distinct() {
        let empty = StateSourceCoverage::observed("fixture".into(), 0, true);
        let point = StateSourceCoverage::observed("fixture".into(), 1, true);
        let denied = StateSourceCoverage::unavailable("fixture".into(), crate::ErrorCode::PermissionDenied, None);
        let irrelevant = StateSourceCoverage::not_applicable("fixture".into());
        let partial = StateSourceCoverage::observed("fixture".into(), 1, false);
        assert_eq!(read_outcome(&point, 1, true).unwrap().state, SourceState::Collected);
        assert_eq!(read_outcome(&empty, 0, true).unwrap().state, SourceState::Empty);
        assert_eq!(read_outcome(&irrelevant, 0, false).unwrap().state, SourceState::NotApplicable);
        assert_eq!(read_outcome(&partial, 1, true).unwrap().state, SourceState::Partial);
        assert!(read_outcome(&partial, 1, true).unwrap().reason.is_none());
        assert!(read_outcome(&point, 1, false).unwrap().reason.is_some());
        assert_eq!(read_outcome(&point, 0, false).unwrap().state, SourceState::Partial);
        assert_eq!(read_outcome(&denied, 0, false).unwrap().state, SourceState::Unavailable);
        assert!(read_outcome(&empty, 1, true).is_err());
    }

    #[test]
    fn a_read_supplies_a_point_only_if_its_coverage_is_valid_and_declares_a_record() {
        let read = |records, complete| StateSourceCoverage::observed("fixture".into(), records, complete);
        assert!(read(1, true).admits_row());
        assert!(read(1, false).admits_row(), "a part has points too");

        let denied = StateSourceCoverage::unavailable("fixture".into(), crate::ErrorCode::PermissionDenied, None);
        let irrelevant = StateSourceCoverage::not_applicable("fixture".into());
        for without_a_record in [read(0, true), read(0, false), denied, irrelevant] {
            assert!(without_a_record.is_valid() && !without_a_record.admits_row(), "{without_a_record:?}");
        }

        let nameless = StateSourceCoverage { source: String::new(), ..read(1, true) };
        let contradictory = StateSourceCoverage { complete_scope: false, ..read(1, true) };
        for invalid in [nameless, contradictory] {
            assert!(!invalid.is_valid() && !invalid.admits_row(), "{invalid:?}");
        }
    }

    #[test]
    fn a_part_is_silent_only_if_it_has_neither_a_stop_nor_an_error_nor_words_for_what_is_missing() {
        let source = |state| StateSourceCoverage { state, ..StateSourceCoverage::observed("errors".into(), 3, false) };
        assert!(source(SourceState::Partial).lacks_rows_without_a_reason());
        assert!(source(SourceState::Unavailable).lacks_rows_without_a_reason());
        for whole in [SourceState::Collected, SourceState::Empty, SourceState::NotApplicable] {
            assert!(!source(whole).lacks_rows_without_a_reason(), "{whole:?}");
        }
        let cut = StateSourceCoverage { stopped: Some(CollectionStop::RowLimit), ..source(SourceState::Partial) };
        let denied = StateSourceCoverage::unavailable("errors".into(), crate::ErrorCode::PermissionDenied, None);
        let since = UnreadLog::Before { time: "2026-10-11T12:00:00Z".into() };
        let newest = source(SourceState::Partial).with_unread_log(Some(since));
        for explained in [cut, denied, newest] {
            assert!(!explained.lacks_rows_without_a_reason(), "{explained:?}");
        }
    }

    #[test]
    fn a_saved_source_proves_that_there_was_nothing_only_if_a_whole_read_had_no_row() {
        let nothing = StateSourceCoverage::observed("errors".into(), 0, true);
        assert!(nothing.is_valid() && nothing.fully_observed());
        let with_rows = StateSourceCoverage { records: 3, ..nothing.clone() };
        let cut = StateSourceCoverage { complete_scope: false, ..nothing };
        for contradictory in [with_rows, cut] {
            assert!(!contradictory.is_valid() && !contradictory.fully_observed(), "{contradictory:?}");
        }
    }

    #[test]
    fn a_hidden_start_leaves_the_rows_whole_and_says_which_right_shows_it() {
        let whole = || StateSourceCoverage::observed("fixture".into(), 2, true);
        let at = |minute| UtcInstant::parse(&format!("2026-12-30T10:{minute:02}:00Z")).unwrap();
        let answer = UnplacedAnswer::new("started_at", Some("A product")).needs("SEE THE START");
        let start = HiddenStart { answer: answer.clone(), ran_since: Some(at(5)) };
        let hidden = whole().with_hidden_start(Some(start.clone()));
        assert!(hidden.is_valid());
        assert_eq!((hidden.state, hidden.complete_scope), (SourceState::Collected, true));
        assert!(hidden.missing_rows_message().unwrap().render().contains("SEE THE START"));
        assert_eq!(hidden.hidden_from(), Some(&answer));
        assert_eq!((whole().hidden_from(), whole().missing_rows_message()), (None, None));

        assert!(start.ran_through_since(&at(6)));
        assert!(!start.ran_through_since(&at(5)) && !start.ran_through_since(&at(4)));
        assert!(!HiddenStart { ran_since: None, ..start.clone() }.ran_through_since(&at(6)));

        let nameless = HiddenStart { answer: UnplacedAnswer::new("started_at", None), ran_since: None };
        assert!(!whole().with_hidden_start(Some(nameless)).is_valid(), "nobody could do anything about it");
        assert!(!hidden.clone().with_server_start(Some(at(1))).is_valid(), "it isn't hidden then");
        assert!(!hidden.with_unplaced(Some(answer)).is_valid(), "one of the two says it");
    }

    #[test]
    fn an_answer_of_an_unknown_run_isnt_complete_and_names_what_is_hidden() {
        let hidden = UnplacedAnswer::new("started_at", Some("A product")).needs("SEE THE START");
        let of_unknown_run = |source: StateSourceCoverage| source.of_unknown_run(Some(&hidden));
        for (rows, complete) in [(2, true), (0, true), (2, false)] {
            let whole = StateSourceCoverage::observed("fixture".into(), rows, complete);
            let source = of_unknown_run(whole.clone());
            assert!(source.is_valid(), "{source:?}");
            assert_eq!((source.state, source.complete_scope), (SourceState::Partial, false));
            assert_eq!((source.records, source.hidden_from()), (rows, Some(&hidden)));
            assert_eq!(whole.clone().of_unknown_run(None), whole);
        }
        let denied = StateSourceCoverage::unavailable("fixture".into(), crate::ErrorCode::PermissionDenied, None);
        let irrelevant = StateSourceCoverage::not_applicable("fixture".into());
        for nothing in [denied, irrelevant] {
            assert_eq!(of_unknown_run(nothing.clone()), nothing, "it has no rows that could be of another run");
        }
    }

    #[test]
    fn only_something_that_is_missing_makes_a_whole_source_partial() {
        let whole = || StateSourceCoverage::observed("fixture".into(), 2, true);
        let unplaced = UnplacedAnswer::new("started_at", Some("A product")).needs("SEE THE START");
        let told = |failure, right, unplaced| {
            [whole().with_failure(failure), whole().with_unproven_right(right), whole().with_unplaced(unplaced)]
        };
        for source in told(None, None, None) {
            assert_eq!(source, whole());
        }
        for source in told(Some(ErrorCode::Timeout.into()), Some("SEE THE ROWS"), Some(unplaced)) {
            assert_eq!((source.state, source.complete_scope), (SourceState::Partial, false), "{source:?}");
            assert!(source.is_valid(), "{source:?}");
        }
    }

    #[test]
    fn only_a_source_that_was_not_read_names_the_read_that_has_its_rows() {
        let elsewhere = StateSourceCoverage::read_elsewhere("fixture".into(), "another.read");
        assert!(elsewhere.is_valid());
        let whole = StateSourceCoverage::observed("fixture".into(), 2, true);
        assert!(!StateSourceCoverage { read_by: elsewhere.read_by.clone(), ..whole }.is_valid(), "its rows are here");
        assert!(!StateSourceCoverage { read_by: Some("".into()), ..elsewhere }.is_valid(), "nobody knows which read");
    }

    #[test]
    fn rows_without_a_value_say_how_many_and_why() {
        let source = StateSourceCoverage::collected("sequences".into(), 9);
        let without = |locked, no_room, too_many| {
            let values = UnreadValues { column: "last_value".into(), locked, no_room, too_many };
            source.clone().with_part(Some(SourcePart::WithoutValue(values)))
        };
        let read = without(1, 0, 2);
        assert!(read.is_valid() && !read.fully_observed(), "nobody knows what the three have");
        assert_eq!(
            read_outcome(&read, 9, true).unwrap().reason_text().unwrap(),
            "1 row of sequences has no last_value, because another session had it locked and a read doesn't wait for that. 2 rows of sequences have no last_value, because one read has no time for more."
        );
        assert_eq!(
            read_outcome(&without(0, 4, 0), 9, true).unwrap().reason_text().unwrap(),
            "4 rows of sequences have no last_value, because the server had no room for the locks that it takes to read them."
        );
        assert!(
            !without(0, 0, 0).is_valid() && !without(5, 5, 0).is_valid(),
            "at least one row, and no more than there are"
        );
    }

    #[test]
    fn a_source_read_as_a_capture_ends_as_the_capture_did_and_names_a_right_only_once() {
        const NEEDS: &[DeclaredRight] = &[DeclaredRight { right: "VIEW DATABASE STATE", on: &[], every_row: None }];
        let source = Source {
            name: "fixture",
            reads: crate::catalog_key!("evidence.incomplete_coverage"),
            delivers: &[],
            needs: NEEDS,
        };
        let ended = |read: StateSourceCoverage, rows| {
            let mut coverage = Coverage::default();
            coverage.captured(&source, &read, rows).map(|()| coverage.outcomes().remove(0))
        };
        let collected = ended(StateSourceCoverage::observed("fixture".into(), 2, true), 2).unwrap();
        assert_eq!((collected.state, collected.reason), (SourceState::Collected, None));
        assert_eq!(
            ended(StateSourceCoverage::observed("fixture".into(), 2, false), 2).unwrap().state,
            SourceState::Partial
        );
        assert_eq!(
            ended(StateSourceCoverage::not_applicable("fixture".into()), 0).unwrap().state,
            SourceState::NotApplicable
        );

        let refused = |rights| {
            let read = StateSourceCoverage::unavailable("fixture".into(), crate::ErrorCode::PermissionDenied, None);
            ended(StateSourceCoverage { missing_right: Some(rights), ..read }, 0).unwrap()
        };
        let declared = refused(MissingRight::named(NEEDS));
        assert_eq!(declared.state, SourceState::Unavailable);
        let another = refused(MissingRight::Named { rights: vec!["SELECT on msdb.dbo.suspect_pages".into()] });
        let said = another.reason.unwrap().to_string();
        assert!(said.contains("SELECT on msdb.dbo.suspect_pages"), "{said}");
        assert!(!declared.reason.unwrap().to_string().contains("msdb"));
        // More rows than the capture says it has.
        assert!(ended(StateSourceCoverage::observed("fixture".into(), 1, true), 2).is_err());
    }

    #[test]
    fn an_unread_count_is_named_and_only_missing_rows_make_the_source_partial() {
        let count = |rows, rows_left_out| UnreadCount { column: "row_count".into(), rows, rows_left_out };
        let source = StateSourceCoverage::collected("tables".into(), 3);
        let shown = source.clone().with_unread_counts(vec![count(2, false)]);
        assert!(shown.fully_observed());
        let outcome = read_outcome(&shown, 3, true).unwrap();
        assert_eq!(outcome.state, SourceState::Collected);
        assert_eq!(
            outcome.reason_text().unwrap(),
            "2 rows of tables had a number in row_count that can't be a count, so they're shown without it."
        );
        let left_out = source.clone().with_unread_counts(vec![count(1, true)]);
        assert!(left_out.is_valid() && !left_out.fully_observed());
        let outcome = read_outcome(&left_out, 3, true).unwrap();
        assert_eq!(outcome.state, SourceState::Partial);
        assert_eq!(
            outcome.reason_text().unwrap(),
            "1 row of tables had a number in row_count that can't be a count, so it was left out and the source is incomplete."
        );
        let mut collected = left_out.clone();
        collected.state = SourceState::Collected;
        collected.complete_scope = true;
        assert!(!collected.is_valid(), "a source can't be complete without some of its rows");
        for counts in [vec![count(0, false)], vec![count(4, false)], vec![count(1, false), count(2, false)]] {
            assert!(!source.clone().with_unread_counts(counts).is_valid());
        }
        assert!(source.clone().with_unread_counts(vec![count(1, false), count(4, true)]).is_valid());
        let saved = serde_json::to_value(&source).unwrap();
        assert!(saved.get("unread_counts").is_none());
    }

    #[test]
    fn a_source_with_only_its_first_rows_says_so_and_proves_no_absence() {
        let (many, of, none) = (
            "Only the first 500 rows of tables were read. There are more.",
            "Only the first 500 of the 1,200 rows of tables were read. One read takes no more.",
            "The telemetry source stopped before the read completed.",
        );
        let closest = "Culprit read 500 of the 1,200 rows of tables. It looked at all of them, and these come closest to their end.";
        let used = "Culprit read 500 of the 1,200 rows of tables, those that used the most of their numbers since the server last \
            reset its statistics. One read looks at no more. A row that is nearly full but was hardly used since then can be \
            missing.";
        let newest =
            "Culprit read 500 rows of tables: the newest ones, and the newest one of every kind. There are more.";
        for (rows, words, part, stop) in [
            (500, many, SourcePart::FirstRows { of: None }, CollectionStop::RowLimit),
            (500, of, SourcePart::FirstRows { of: Some(1_200) }, CollectionStop::RowLimit),
            (500, closest, SourcePart::Chosen { of: 1_200, by: ChosenBy::ClosestToEnd }, CollectionStop::RowLimit),
            (500, used, SourcePart::Chosen { of: 1_200, by: ChosenBy::MostUsed }, CollectionStop::RowLimit),
            (500, newest, SourcePart::NewestOfEachKind, CollectionStop::RowLimit),
            (0, none, SourcePart::FirstRows { of: None }, CollectionStop::RowLimit),
            (0, none, SourcePart::FirstRows { of: Some(1_200) }, CollectionStop::RowLimit),
            (500, many, SourcePart::FirstBytes, CollectionStop::ByteLimit),
            (0, none, SourcePart::FirstBytes, CollectionStop::ByteLimit),
        ] {
            let first = StateSourceCoverage::observed("tables".into(), rows, true).with_part(Some(part));
            assert!(first.is_valid() && !first.fully_observed());
            assert_eq!((first.state, first.stopped), (SourceState::Partial, Some(stop)));
            let outcome = read_outcome(&first, rows as usize, true).unwrap();
            assert_eq!(outcome.state, SourceState::Partial);
            assert_eq!(outcome.reason_text().unwrap(), words);
            // A right that the login lacks is another reason, and doesn't take the place of this one.
            let failure = SourceFailure::missing(&["SEE STATE"]);
            let hidden = SourceRefusal::MissingRight { rights: vec!["SEE STATE".into()], every_read_asks: None }
                .message()
                .render();
            let outcome = read_outcome(&first.with_failure(Some(failure)), rows as usize, true).unwrap();
            let said = outcome.reason_text().unwrap();
            assert!(said.contains(words) && said.contains(&*hidden), "{said}");
        }
        for all in [499, 500] {
            let part = Some(SourcePart::FirstRows { of: Some(all) });
            assert!(!StateSourceCoverage::observed("tables".into(), 500, true).with_part(part).is_valid(), "{all}");
        }
        let newest = Some(SourcePart::NewestOfEachKind);
        let newest = StateSourceCoverage::observed("tables".into(), 500, true).with_part(newest);
        let counted = StateSourceCoverage { all_rows: Some(1_200), ..newest.clone() };
        let in_time = StateSourceCoverage { stopped: Some(CollectionStop::TimedOut), ..newest };
        assert!(!counted.is_valid() && !in_time.is_valid(), "only a read that got its rows knows which ones they are");
        let whole = StateSourceCoverage::collected("tables".into(), 500);
        assert!(!StateSourceCoverage { all_rows: Some(1_200), ..whole }.is_valid());
    }

    #[test]
    fn a_list_in_parts_says_how_far_it_came_and_names_the_tables_that_were_gone_at_its_end() {
        let list = |tables| {
            StateSourceCoverage::observed("tables".into(), 500, true).with_part(Some(SourcePart::Tables(tables)))
        };
        let first = |read, of, stopped| list(ListedTables::First { read, of, stopped });
        let said = |list: &StateSourceCoverage| read_outcome(list, 500, true).unwrap().reason_text().map(String::from);
        for (partial, words) in [
            (
                first(500, 1_200, CollectionStop::TimedOut),
                "tables was read for only 500 of the 1.2K tables, because the time of one read was over.",
            ),
            (
                first(0, 1_200, CollectionStop::RowLimit),
                "tables was read for only 0 of the 1.2K tables. One read takes no more.",
            ),
            (
                list(ListedTables::Changed { changed: 13, of: 1_200, allowed: 12 }),
                "While tables was read, 13 of the 1.2K tables were created, renamed or dropped. No check uses a list in \
                 which more than 12 changed.",
            ),
        ] {
            assert!(partial.is_valid() && !partial.fully_observed());
            assert_eq!((partial.state, said(&partial).as_deref()), (SourceState::Partial, Some(words)));
            let whole = StateSourceCoverage { state: SourceState::Collected, complete_scope: true, ..partial };
            assert!(!whole.is_valid());
        }
        let cut = |list: StateSourceCoverage| list.cut_message().map(|message| message.render());
        assert_eq!(
            cut(first(500, 1_200, CollectionStop::RowLimit)),
            said(&first(500, 1_200, CollectionStop::RowLimit))
        );
        assert_eq!(cut(list(ListedTables::Changed { changed: 13, of: 1_200, allowed: 12 })), None, "no limit ended it");
        let rows = StateSourceCoverage::observed("tables".into(), 500, true);
        assert!(
            cut(rows.clone().with_part(Some(SourcePart::FirstRows { of: Some(1_200) }))).unwrap().contains("1,200")
        );
        assert_eq!(cut(rows), None);
        let gone = list(ListedTables::Without { gone: vec!["_orders_new".into()] });
        assert!(gone.is_valid() && gone.fully_observed(), "the list has every table that there was at its end");
        assert_eq!(said(&gone), None);
        assert_eq!(gone.tables.unwrap().gone(), ["_orders_new"]);
        for wrong in [
            list(ListedTables::Without { gone: vec![] }),
            first(1_200, 1_200, CollectionStop::TimedOut),
            first(500, 1_200, CollectionStop::SourceUnavailable),
            list(ListedTables::Changed { changed: 12, of: 1_200, allowed: 12 }),
        ] {
            assert!(!wrong.is_valid(), "{wrong:?}");
        }
    }

    #[test]
    fn a_list_names_the_tables_that_the_server_could_not_open_whatever_else_it_lacks() {
        let list = |count, names: &[&str], rest: Option<ListedTables>| {
            let tables = UnopenedTables::new(count, names.iter().map(ToString::to_string));
            let part =
                SourcePart::WithoutUnopened { tables, rest: rest.map(|rest| Box::new(SourcePart::Tables(rest))) };
            StateSourceCoverage::observed("tables".into(), 500, true).with_part(Some(part))
        };
        let said = |list: &StateSourceCoverage| read_outcome(list, 500, true).unwrap().reason_text().map(String::from);
        let six = ["a", "b", "c", "d", "e", "f"];
        for (list, words) in [
            (
                list(1, &["orders"], None),
                "The server couldn't open the table orders while tables was read, for example because another session was \
                 changing it. Nothing is known about it now.",
            ),
            (
                list(2, &["lines", "orders"], None),
                "The server couldn't open the tables lines and orders while tables was read, for example because another \
                 session was changing them. Nothing is known about them now.",
            ),
            (
                list(6, &six, None),
                "The server couldn't open 6 tables while tables was read, for example because another session was changing \
                 them. Nothing is known about them now. Among them are a, b, c, d and e.",
            ),
            (
                list(3, &[], None),
                "The server couldn't open 3 tables while tables was read, for example because another session was changing \
                 them. Nothing is known about them now.",
            ),
        ] {
            assert!(list.is_valid() && !list.fully_observed() && list.state == SourceState::Partial, "{list:?}");
            assert_eq!(said(&list).as_deref(), Some(words));
        }
        let first = ListedTables::First { read: 500, of: 1_200, stopped: CollectionStop::TimedOut };
        let both = list(1, &["orders"], Some(first.clone()));
        assert!(both.is_valid() && both.tables == Some(first), "{both:?}");
        let words = said(&both).unwrap();
        assert!(words.contains("500 of the 1.2K tables") && words.contains("the table orders"), "{words}");
        let gone = list(1, &["orders"], Some(ListedTables::Without { gone: vec!["_orders_new".into()] }));
        assert!(gone.is_valid() && gone.state == SourceState::Partial, "{gone:?}");
        let whole = StateSourceCoverage { state: SourceState::Collected, complete_scope: true, ..gone };
        assert!(!whole.is_valid(), "a whole list has every table");
        for wrong in [list(0, &[], None), list(1, &["a", "b"], None), list(1, &[""], None)] {
            assert!(!wrong.is_valid(), "{wrong:?}");
        }
    }

    #[test]
    fn the_thousand_and_first_table_that_the_server_could_not_open_is_counted_and_not_named() {
        let names: Vec<_> = (1..=1_001).map(|table| format!("table-{table:04}")).collect();
        let mut tables = UnopenedTables::new(1_001, names.clone());
        assert_eq!((tables.count, tables.names.len()), (1_001, 1_000));
        assert_eq!(tables.names, names[..1_000], "the first ones are kept");
        assert!(tables.is_valid(), "a full list is fine");
        tables.names = names;
        assert!(!tables.is_valid(), "nobody saves more names than that");
    }

    #[test]
    fn a_list_names_the_tables_that_nobody_could_tell_and_says_why_whatever_else_it_lacks() {
        let list = |tables, unread, rest: Option<SourcePart>| {
            let tables = Box::new(UnmatchedTables::of(tables, unread).unwrap());
            let part = SourcePart::WithoutUnmatched { tables, rest: rest.map(Box::new) };
            StateSourceCoverage::observed("counters".into(), 3, true).with_part(Some(part))
        };
        let said = |list: &StateSourceCoverage| read_outcome(list, 3, true).unwrap().reason_text().map(String::from);
        let names = |count| (1..=count).map(|table| format!("t{table:04}")).collect::<Vec<_>>();
        for (list, words) in [
            (
                list(names(1), None, None),
                "counters has the table t0001 in lower case, and Culprit couldn't tell which table of the database that is. \
                 What counters says about it is left out. Among the names that the database shows, none fits, or more \
                 than one does.",
            ),
            (
                list(names(2), None, None),
                "counters has the tables t0001 and t0002 in lower case, and Culprit couldn't tell which tables of the \
                 database they are. What counters says about them is left out. Among the names that the database shows, \
                 none fits, or more than one does.",
            ),
            (
                list(names(6), None, None),
                "counters has 6 tables in lower case, such as t0001, t0002, t0003, t0004 and t0005, and Culprit couldn't \
                 tell which tables of the database they are. What counters says about them is left out. Among the names \
                 that the database shows, none fits, or more than one does.",
            ),
        ] {
            assert!(list.is_valid() && !list.fully_observed(), "{list:?}");
            assert_eq!(said(&list).unwrap(), words);
        }
        for (stopped, why) in [
            (CollectionStop::RowLimit, "The database has more tables than Culprit reads the names of.".to_owned()),
            (CollectionStop::TimedOut, CollectionStop::TimedOut.message().render()),
        ] {
            let unread = list(names(1), Some(UnreadAnswer::Stopped(stopped)), None);
            assert!(unread.is_valid());
            let words = said(&unread).unwrap();
            assert!(words.ends_with(&why) && !words.contains("none fits"), "{words}");
        }
        let both = list(names(1), None, Some(SourcePart::FirstRows { of: Some(9) }));
        assert_eq!((both.is_valid(), both.all_rows, both.stopped), (true, Some(9), Some(CollectionStop::RowLimit)));
        assert!(said(&both).unwrap().contains("the table t0001"));
        let kept = list(names(1_001), None, None).unmatched_tables.unwrap();
        assert_eq!((kept.count, kept.names.len()), (1_001, 1_000), "a table without its name is still counted");
        assert_eq!(UnmatchedTables::of([], None), None);
        let rests = |after| UnreadAnswer::Rests {
            after: Box::new(after),
            until: UtcInstant::parse("2026-12-31T05:00:00Z").unwrap(),
        };
        let once = rests(UnreadAnswer::Stopped(CollectionStop::TimedOut));
        assert!(list(names(1), Some(once.clone()), None).is_valid());
        assert!(!list(names(1), Some(rests(once)), None).is_valid(), "no question rests because of a rest");
        for (count, names) in [(3, names(1)), (1, vec![String::new()]), (0, vec![])] {
            let part = SourcePart::WithoutUnmatched {
                tables: Box::new(UnmatchedTables { count, names, unread: None }),
                rest: None,
            };
            let wrong = StateSourceCoverage::observed("counters".into(), 3, true).with_part(Some(part));
            assert!(!wrong.is_valid(), "{wrong:?}");
        }
        let whole = StateSourceCoverage { state: SourceState::Collected, complete_scope: true, ..both };
        assert!(!whole.is_valid(), "a whole list has every table");
    }

    #[test]
    fn a_source_that_a_cut_statement_read_with_others_says_that_nobody_knows_its_rest() {
        let words = "The statement that read waits reached its row limit and ended early. Nobody knows whether waits has \
                     more rows.";
        for rows in [0, 3] {
            let read =
                StateSourceCoverage::observed("waits".into(), rows, true).with_part(Some(SourcePart::UnknownRest));
            assert!(read.is_valid() && !read.fully_observed());
            assert_eq!((read.state, read.stopped), (SourceState::Partial, None), "it may be whole");
            let outcome = read_outcome(&read, rows as usize, true).unwrap();
            assert_eq!((outcome.state, outcome.reason_text().unwrap()), (SourceState::Partial, words));
            assert_eq!(serde_json::to_value(&read).unwrap()["unknown_rest"], true);
            let state = if rows == 0 { SourceState::Empty } else { SourceState::Collected };
            assert!(!StateSourceCoverage { state, complete_scope: true, ..read }.is_valid());
        }
        let whole = StateSourceCoverage::collected("waits".into(), 3);
        assert!(whole.is_valid() && serde_json::to_value(&whole).unwrap().get("unknown_rest").is_none());
    }

    #[test]
    fn a_partial_source_says_why_and_that_nothing_failed() {
        let whys = [
            (WhyPartial::OneMoment, "waited at the moment of the read"),
            (WhyPartial::RunningPlan, "while it was still running"),
            (WhyPartial::OnlyAsked, "only what this question asked for"),
            (WhyPartial::OneReplica, "this copy of the database knows"),
            (WhyPartial::KeptHistory, "that the server still keeps"),
            (WhyPartial::FilteredLog, "may have happened that isn't there"),
            (WhyPartial::LeftOut, "didn't return everything"),
            (WhyPartial::UnknownDatabase, "to which database"),
            (WhyPartial::UnknownCopies, "for which copies of the database"),
            (WhyPartial::UnknownServer, "which server"),
            (WhyPartial::RequestsGone, "ended or went on"),
            (WhyPartial::NotUnderstood, "couldn't read some entries"),
            (WhyPartial::NotRecording, "records no new ones"),
            (WhyPartial::PerhapsOnPrimary, "read it on the primary"),
            (WhyPartial::TooCostly, "too much work"),
            (WhyPartial::SilentMembers, "gave no complete answer"),
        ];
        for (why, words) in whys {
            for rows in [0, 3] {
                let read = StateSourceCoverage::partial("rows".into(), rows, why);
                let whole = StateSourceCoverage::collected("rows".into(), rows);
                assert_eq!(whole.with_part(Some(SourcePart::Because(why))), read, "{why:?}");
                assert!(read.is_valid() && !read.fully_observed() && !read.lacks_rows_without_a_reason(), "{why:?}");
                assert_eq!((read.state, read.stopped, read.error_code), (SourceState::Partial, None, None), "{why:?}");
                let outcome = read_outcome(&read, rows as usize, true).unwrap();
                assert_eq!(outcome.state, SourceState::Partial, "{why:?}");
                assert!(outcome.reason_text().unwrap().contains(words), "{why:?}: {:?}", outcome.reason_text());
                let state = if rows == 0 { SourceState::Empty } else { SourceState::Collected };
                assert!(!StateSourceCoverage { state, complete_scope: true, ..read.clone() }.is_valid(), "{why:?}");
                // A list that is cut besides has both reasons.
                let cut = read.with_part(Some(SourcePart::FirstRows { of: None }));
                assert_eq!((cut.why_partial, cut.stopped), (Some(why), Some(CollectionStop::RowLimit)), "{why:?}");
            }
        }
    }

    #[test]
    fn an_answer_without_its_server_names_the_missing_value_the_product_and_the_right() {
        let answer = |product| UnplacedAnswer::new("ReplicaID", product);
        for (answer, words) in [
            (answer(None), "The server didn't return a usable ReplicaID."),
            (answer(Some("Shop Tier")), "On Shop Tier, the server didn't return a usable ReplicaID."),
            (answer(Some("card 4111")), "The server didn't return a usable ReplicaID."),
            (
                answer(None).needs("SEE STATE"),
                "The server didn't return a usable ReplicaID. A login with SEE STATE can see it.",
            ),
            (
                answer(Some("Shop Tier")).needs("SEE STATE"),
                "On Shop Tier, the server didn't return a usable ReplicaID. A login with SEE STATE can see it.",
            ),
        ] {
            assert_eq!(answer.message().render(), words);
            let mut coverage = StateSourceCoverage::observed("sessions".into(), 1, false);
            coverage.unplaced = Some(answer.clone());
            assert!(coverage.is_valid() && !coverage.fully_observed());
            assert_eq!(coverage.missing_rows_message().unwrap().render(), words);
            let complete =
                StateSourceCoverage { unplaced: Some(answer), ..StateSourceCoverage::collected("sessions".into(), 1) };
            assert!(!complete.is_valid(), "rows of an unknown server are never all that a question needs");
        }
        let nameless = StateSourceCoverage {
            unplaced: Some(answer(None).needs("")),
            ..StateSourceCoverage::observed("sessions".into(), 1, false)
        };
        assert!(!nameless.is_valid());
    }

    #[test]
    fn only_a_refusal_for_want_of_a_right_names_what_the_login_lacks() {
        use crate::error::{DatabaseFailure, DeclaredRight, FailureClass};
        const DECLARED: &[DeclaredRight] = &[DeclaredRight::everywhere("SEE STATE")];
        const NONE: &[DeclaredRight] = &[];
        let named = |right: &str| Some(MissingRight::Named { rights: vec![right.into()] });
        let right = |failure| StateSourceCoverage::unavailable("sessions".into(), failure, None).missing_right;
        let denied = || Error::new(ErrorCode::PermissionDenied, "fixture denied");
        assert_eq!(right(SourceFailure::of(&denied(), DECLARED)), named("SEE STATE"));
        // The reader that was refused knows better than the declaration of its source.
        let exact = SourceRefusal::missing_right(&[DeclaredRight::everywhere("SEE LOCKS")]).into_error();
        assert_eq!(right(SourceFailure::of(&exact, DECLARED)), named("SEE LOCKS"));
        // It says that nobody knows the right instead of saying nothing.
        assert_eq!(right(SourceFailure::of(&denied(), NONE)), Some(MissingRight::NotKnown));
        assert_eq!(right(ErrorCode::PermissionDenied.into()), Some(MissingRight::NotKnown));
        let read_only = denied().with_class(FailureClass::Database { kind: DatabaseFailure::Contention, code: None });
        assert_eq!(right(SourceFailure::of(&read_only, DECLARED)), Some(MissingRight::NotKnown));
        // Another failure is no question of rights.
        let slow = Error::new(ErrorCode::Timeout, "fixture timeout");
        assert_eq!(right(SourceFailure::of(&slow, DECLARED)), None);
        assert_eq!(right(SourceFailure::coded(ErrorCode::Timeout, DECLARED)), None);
        assert_eq!(right(SourceFailure::coded(ErrorCode::PermissionDenied, DECLARED)), named("SEE STATE"));
    }

    #[test]
    fn a_source_says_which_right_its_reader_lacks_with_rows_and_without() {
        let hidden = SourceFailure::missing(&["SEE STATE"]);
        let words = SourceRefusal::MissingRight { rights: vec!["SEE STATE".into()], every_read_asks: None }.message();
        let stopped = Some(CollectionStop::SourceUnavailable);
        let unread = StateSourceCoverage::unavailable("sessions".into(), hidden.clone(), stopped);
        let partial = StateSourceCoverage::observed("sessions".into(), 1, false).with_failure(Some(hidden.clone()));
        for source in [&unread, &partial] {
            assert!(source.is_valid());
            assert_eq!(source.failure(), Some(hidden.clone()));
            assert_eq!(source.failure_message(|_| unreachable!()), Some(words.clone()));
            let saved = serde_json::to_string(source).unwrap();
            assert_eq!(&serde_json::from_str::<StateSourceCoverage>(&saved).unwrap(), source);
        }
        assert_eq!(partial.missing_rows_message().unwrap().render(), words.render());
        // The words for rows of an unknown server name the same right once.
        let unplaced = UnplacedAnswer::new("ReplicaID", None).needs("SEE STATE");
        let twice = StateSourceCoverage { unplaced: Some(unplaced.clone()), ..partial.clone() };
        assert_eq!(twice.missing_rows_message().unwrap().render(), unplaced.message().render());
        // Without a name the words for the error stay.
        let nameless = StateSourceCoverage::unavailable("sessions".into(), ErrorCode::PermissionDenied, None);
        assert!(nameless.is_valid() && nameless.missing_rows_message().is_none());
        let on_error = |_| CollectionStop::SourceNotReady.message();
        assert_eq!(nameless.failure_message(on_error), Some(CollectionStop::SourceNotReady.message()));
        // A right belongs to a refusal, and it has a name or says that it has none.
        assert!(!StateSourceCoverage { error_code: Some(ErrorCode::Timeout), ..unread.clone() }.is_valid());
        assert!(!StateSourceCoverage { error_code: None, ..partial.clone() }.is_valid());
        for rights in [vec![], vec![String::new()]] {
            assert!(
                !StateSourceCoverage { missing_right: Some(MissingRight::Named { rights }), ..unread.clone() }
                    .is_valid()
            );
        }
        assert!(partial.with_failure(None).missing_right.is_none());
    }

    #[test]
    fn a_source_that_took_too_long_says_how_long_it_was_allowed_to_take() {
        let late = SourceFailure::not_in_time(std::time::Duration::from_millis(900));
        let source = StateSourceCoverage::unavailable("tables".into(), late.clone(), None);
        assert!(source.is_valid() && !source.fully_observed());
        assert_eq!(source.failure(), Some(late));
        let saved = serde_json::to_string(&source).unwrap();
        assert_eq!(serde_json::from_str::<StateSourceCoverage>(&saved).unwrap(), source);
        let outcome = read_outcome(&source, 0, true).unwrap();
        assert!(outcome.reason_text().unwrap().contains("more than 900 ms for tables"));
        // Only a source without rows can have been too slow.
        let state = SourceState::Partial;
        assert!(!StateSourceCoverage { state, ..source.clone() }.is_valid());
        assert!(!StateSourceCoverage { error_code: Some(ErrorCode::QueryFailed), ..source.clone() }.is_valid());
        assert!(source.with_failure(None).time_limit_ms.is_none());
    }

    #[test]
    fn a_source_that_nobody_asked_for_after_slow_ones_says_so_wherever_its_failure_goes() {
        let failure = SourceFailure::after_slow_parts();
        let source = StateSourceCoverage::unavailable("tables".into(), failure.clone(), None);
        assert!(source.is_valid(), "{source:?}");
        assert_eq!((source.stopped, source.time_limit_ms), (Some(CollectionStop::AfterSlowPart), None));
        assert_eq!(source.failure(), Some(failure));
        // Any other reason to stop belongs to the source itself. Its failure is the same as one without it.
        let late = SourceFailure::not_in_time(std::time::Duration::from_secs(1));
        let stopped = StateSourceCoverage::unavailable("tables".into(), late.clone(), Some(CollectionStop::TimedOut));
        assert_eq!(stopped.failure(), Some(late));
    }

    #[test]
    fn a_source_whose_answer_was_refused_says_what_was_wrong_with_it() {
        use crate::error::{ExpectedValue, FoundValue};
        let answer = RefusedAnswer::column("log_size", ExpectedValue::WholeNumber, FoundValue::Null);
        let error = CollectionStop::InvalidPage.error().with_refused_answer(answer.clone());
        let stopped = Some(CollectionStop::InvalidPage);
        let plain = StateSourceCoverage::unavailable("replicas".into(), error.code, stopped);
        let refused = plain.clone().with_refused_answer(&error);
        assert!(refused.is_valid() && !refused.fully_observed());
        assert_eq!(refused.failure_message(|_| unreachable!()), Some(answer.message()));
        let outcome = read_outcome(&refused, 0, true).unwrap();
        assert_eq!(outcome.reason_text().unwrap(), answer.message().render());
        assert_eq!(plain.failure_message(|_| unreachable!()), Some(CollectionStop::InvalidPage.message()));
        // An error without a refused answer adds nothing, and what was refused can't have delivered rows.
        assert_eq!(plain.clone().with_refused_answer(&CollectionStop::InvalidPage.error()), plain);
        assert!(serde_json::to_value(&plain).unwrap().get("refused").is_none());
        for other in [
            StateSourceCoverage::collected("replicas".into(), 1),
            StateSourceCoverage::observed("replicas".into(), 0, false),
            StateSourceCoverage::not_applicable("replicas".into()),
        ] {
            assert!(!other.with_refused_answer(&error).is_valid());
        }
    }

    #[test]
    fn a_scan_says_which_column_kept_a_source_from_being_read() {
        use crate::error::{ExpectedValue, FoundValue};
        let answer = RefusedAnswer::column("log_size", ExpectedValue::WholeNumber, FoundValue::Null);
        let plain = CollectionStop::InvalidPage.error();
        let own = Error::new(ErrorCode::QueryFailed, "The sizes could not be read.");
        for (error, words) in [
            (plain.clone(), plain.message_source().render()),
            (plain.with_refused_answer(answer.clone()), answer.message().render()),
            (
                own.with_refused_answer(answer.clone()),
                format!("The sizes could not be read. {}", answer.message().render()),
            ),
        ] {
            let mut coverage = Coverage::default();
            coverage.source_failed(&PRIMARY, &error);
            assert_eq!(coverage.outcomes()[0].reason_text().unwrap(), words);
            let (_, missing, notes) = coverage.finish();
            assert_eq!(notes[0].message.text(), words);
            assert!(missing[0].reason.text().contains(&words));
        }
    }

    #[test]
    fn a_log_that_was_not_read_to_its_beginning_never_establishes_that_nothing_happened() {
        let before = UnreadLog::Before { time: "2026-10-11T12:00:00Z".into() };
        let newest = |after: Option<&str>, before: Option<&str>| UnreadLog::Newest {
            after: after.map(Into::into),
            before: before.map(Into::into),
            not_by_time: false,
        };
        let since = newest(Some("2026-10-11T12:00:00Z"), None);
        let both = newest(None, Some("2026-10-11T11:00:00Z"));
        let slower = UnreadLog::Newest { after: None, before: None, not_by_time: true };
        let of_server = UnreadLog::BeforeOnTheServersClock { time: "2026-10-11T12:00:00.003".into() };
        for (unread, records, words) in [
            (
                &of_server,
                128,
                "errors was read back to 2026-10-11T12:00:00.003 on the server's clock. Older entries were left out, so \
                 something that happens rarely can be missing.",
            ),
            (
                &before,
                0,
                "errors was read back to 2026-10-11T12:00:00Z. Older entries were left out, so something that happens \
                 rarely can be missing.",
            ),
            (
                &before,
                3,
                "errors was read back to 2026-10-11T12:00:00Z. Older entries were left out, so something that happens \
                 rarely can be missing.",
            ),
            (
                &since,
                3,
                "There wasn't enough time to read errors to its end, so entries after 2026-10-11T12:00:00Z can be missing.",
            ),
            (
                &both,
                0,
                "There wasn't enough time to read errors to its end, so its newest entries can be missing. errors was read \
                 back to 2026-10-11T11:00:00Z. Older entries were left out, so something that happens rarely can be missing.",
            ),
            (
                &slower,
                3,
                "This server doesn't find entries by their time the way Culprit expects, so reading errors takes longer. \
                 There wasn't enough time to read errors to its end, so its newest entries can be missing.",
            ),
        ] {
            // Without the log this source would be complete, and with no records it would say that nothing happened.
            let whole = StateSourceCoverage::collected("errors".into(), records);
            assert!(whole.fully_observed());
            assert_eq!(whole.clone().with_unread_log(None), whole);
            let read = whole.with_unread_log(Some(unread.clone()));
            assert!(read.is_valid() && !read.fully_observed() && !read.complete_scope);
            let outcome = read_outcome(&read, records as usize, true).unwrap();
            assert_eq!(outcome.state, SourceState::Partial);
            assert_eq!(outcome.reason_text().unwrap(), words);
            let claimed = StateSourceCoverage { state: SourceState::Empty, complete_scope: true, ..read };
            assert!(!claimed.is_valid(), "a source can't be complete without the rest of its log");
        }
        for unread in [
            newest(Some("yesterday"), None),
            newest(None, Some("yesterday")),
            UnreadLog::Before { time: "yesterday".into() },
            UnreadLog::BeforeOnTheServersClock { time: "2026-10-11T12:00:00Z".into() },
        ] {
            assert!(!StateSourceCoverage::collected("errors".into(), 0).with_unread_log(Some(unread)).is_valid());
        }
        let whole = serde_json::to_value(StateSourceCoverage::collected("errors".into(), 1)).unwrap();
        assert!(whole.get("unread_log").is_none());
    }

    #[test]
    fn what_was_left_out_of_a_servers_files_is_said_part_by_part() {
        assert!(UnreadFiles::default().is_empty());
        let said = |files: UnreadFiles| {
            assert!(!files.is_empty());
            UnreadLog::Files(files).message("the log").render()
        };
        assert_eq!(
            said(UnreadFiles { unreadable: 2, ..UnreadFiles::default() }),
            "2 entries of the server's log were left out, because they're too long or don't follow the format that the \
             collector expects there."
        );
        assert_eq!(
            said(UnreadFiles { earlier_run: 1, older_files: true, ..UnreadFiles::default() }),
            "1 entry of the server's log is from before the server's last start, so it was left out. Older files of the \
             server's log were left out."
        );
    }

    fn skipped(from: Option<&str>, until: Option<&str>) -> UnreadFiles {
        let at = |time: Option<&str>| time.map(|time| UtcInstant::parse(&format!("2026-10-11T{time}:00Z")).unwrap());
        UnreadFiles { skipped: Some(SkippedEntries { from: at(from), until: at(until) }), ..UnreadFiles::default() }
    }

    #[test]
    fn a_read_that_went_on_at_the_newest_entries_says_from_when_to_when_some_are_missing() {
        let said = |files: UnreadFiles| UnreadLog::Files(files).message("the log").render();
        assert_eq!(
            said(skipped(Some("12:00"), Some("12:07"))),
            "The server wrote more to its log than one read can take, so the entries from 2026-10-11T12:00:00Z to \
             2026-10-11T12:07:00Z were left out. Errors from that time can be missing."
        );
        assert_eq!(
            said(skipped(None, Some("12:07"))),
            "The server's log was read back to 2026-10-11T12:07:00Z. Older entries were left out."
        );
        assert_eq!(
            said(skipped(Some("12:00"), None)),
            "The server wrote more to its log than one read can take, so a part of it was left out. Errors from that time \
             can be missing."
        );
        let is_valid = |files: UnreadFiles| {
            StateSourceCoverage::collected("the log".into(), 1)
                .with_unread_log(Some(UnreadLog::Files(files)))
                .is_valid()
        };
        assert!(is_valid(skipped(Some("12:00"), Some("12:00"))) && is_valid(skipped(Some("12:00"), None)));
        assert!(!is_valid(skipped(Some("12:07"), Some("12:00"))), "the first one is later than the one after the last");
        let gap = skipped(Some("12:00"), Some("12:07"));
        assert_eq!(gap.unusable(), None, "the next read goes on behind them, and no setting has to change");
        assert_eq!(gap.missing_for_good(), Some(gap.clone()));
        let passing = UnreadFiles { earlier_run: 4, lost: true, older_files: true, ..UnreadFiles::default() };
        assert_eq!(passing.missing_for_good(), None);
        let unreadable = UnreadFiles { unreadable: 3, ..UnreadFiles::default() };
        assert_eq!(unreadable.clone().and(passing).missing_for_good(), Some(unreadable.clone()));
        let both = UnreadFiles { unreadable: 3, ..gap };
        assert_eq!(both.missing_for_good(), Some(both.clone()));
        assert_eq!(both.unusable(), Some(unreadable));
    }

    #[test]
    fn two_gaps_count_as_the_time_over_both() {
        let (early, late) = (skipped(Some("12:00"), Some("12:07")), skipped(Some("12:30"), Some("12:31")));
        assert_eq!(early.clone().and(late.clone()), skipped(Some("12:00"), Some("12:31")));
        assert_eq!(late.and(early.clone()), skipped(Some("12:00"), Some("12:31")));
        assert_eq!(early.clone().and(UnreadFiles::default()), early);
        assert_eq!(UnreadFiles::default().and(early.clone()), early);
        assert_eq!(early.and(skipped(None, Some("12:08"))), skipped(None, Some("12:08")), "nobody knows its start");
    }

    #[test]
    fn only_entries_that_the_next_read_cannot_use_either_need_a_change() {
        let passing = UnreadFiles { earlier_run: 4, lost: true, older_files: true, ..UnreadFiles::default() };
        assert_eq!(passing.unusable(), None);
        let without_zone = UnreadFiles { without_zone: 2, ..UnreadFiles::default() };
        let unreadable = UnreadFiles { unreadable: 3, ..UnreadFiles::default() };
        let both = UnreadFiles { without_zone: 2, unreadable: 3, ..UnreadFiles::default() };
        assert_eq!(without_zone.clone().and(unreadable.clone()), both);
        let all = UnreadFiles { without_zone: 2, unreadable: 3, ..passing.clone() };
        assert_eq!(passing.clone().and(both.clone()), all);
        assert_eq!(both.clone().and(passing.clone()), all);
        for unusable in [&without_zone, &unreadable, &both] {
            assert_eq!(unusable.clone().and(passing.clone()).unusable().as_ref(), Some(unusable));
        }
        let read = |left_out| StateSourceCoverage::collected("the log".into(), 1).with_unread_log(left_out);
        assert_eq!(read(Some(UnreadLog::Files(both.clone().and(passing.clone())))).unusable_entries(), Some(both));
        let older = UnreadLog::Before { time: "2026-10-11T12:00:00Z".into() };
        for usable in [None, Some(UnreadLog::Files(passing)), Some(older)] {
            assert_eq!(read(usable).unusable_entries(), None);
        }
    }

    #[test]
    fn sessions_stay_complete_when_only_their_blockers_were_not_read() {
        let poll = StateSourceCoverage::collected("sessions".into(), 3);
        let late = UnreadAnswer::because_of(&CollectionStop::TimedOut.error());
        let unread = poll.clone().with_unread_blockers(Some(late.clone()));
        assert!(unread.is_valid() && unread.fully_observed());
        let outcome = read_outcome(&unread, 3, true).unwrap();
        assert_eq!(outcome.state, SourceState::Collected);
        let words = "If a session waits for a lock, it isn't known for whom, because that wasn't read.";
        assert_eq!(outcome.reason_text().unwrap(), format!("{words} {}", CollectionStop::TimedOut.message().render()));
        let right = crate::error::DeclaredRight::everywhere("SEE LOCKS");
        let refused = UnreadAnswer::because_of(&SourceRefusal::missing_right(&[right]).into_error());
        let named = poll.clone().with_unread_blockers(Some(refused.clone())).missing_rows_message().unwrap().render();
        assert!(named.starts_with(words) && named.contains("the right SEE LOCKS"), "{named}");
        let nobody = StateSourceCoverage::collected("sessions".into(), 0);
        assert!(!nobody.with_unread_blockers(Some(late.clone())).is_valid(), "nobody was there to wait");
        let until = UtcInstant::parse("2026-01-17T10:05:00Z").unwrap();
        let rests = |after| UnreadAnswer::Rests { after: Box::new(after), until: until.clone() };
        let resting = poll.clone().with_unread_blockers(Some(rests(late.clone())));
        assert!(resting.is_valid() && resting.fully_observed());
        let asked_again = "Culprit didn't ask this time, because of how the question ended before. \
                           It asks again from 2026-01-17T10:05:00Z on.";
        assert_eq!(
            resting.unread_blockers_message().unwrap().render(),
            format!("{words} {asked_again} {}", CollectionStop::TimedOut.message().render())
        );
        assert!(
            !poll.clone().with_unread_blockers(Some(rests(rests(late.clone())))).is_valid(),
            "a rest has one reason"
        );
        let both = poll.clone().with_unread_blockers([late, refused]);
        let said = both.unread_blockers_message().unwrap().render();
        assert!(
            both.is_valid() && said.starts_with(&format!("{words} {}", CollectionStop::TimedOut.message().render()))
        );
        assert!(said.contains("the right SEE LOCKS") && said.matches(words).count() == 1, "{said}");
        assert!(serde_json::to_value(poll).unwrap().get("unread_blockers").is_none());
    }

    #[test]
    fn sessions_stay_complete_when_only_their_transactions_were_refused() {
        let poll = StateSourceCoverage::collected("sessions".into(), 3);
        assert!(poll.unread_transactions_message().is_none());
        assert!(serde_json::to_value(&poll).unwrap().get("unread_transactions").is_none());
        let right = crate::error::DeclaredRight::everywhere("SEE TRANSACTIONS");
        let refused = UnreadAnswer::because_of(&SourceRefusal::missing_right(&[right]).into_error());
        let unread = poll.with_unread_transactions(Some(refused.clone()));
        assert!(unread.is_valid() && unread.fully_observed());
        let outcome = read_outcome(&unread, 3, true).unwrap();
        assert_eq!(outcome.state, SourceState::Collected);
        let said = outcome.reason_text().unwrap();
        assert!(said.starts_with("The server didn't show which transactions the sessions have open"), "{said}");
        assert!(said.contains("the right SEE TRANSACTIONS"), "{said}");
        let nobody = StateSourceCoverage::collected("sessions".into(), 0);
        assert!(!nobody.with_unread_transactions(Some(refused)).is_valid(), "nobody was there to have one");
    }

    #[test]
    fn sessions_stay_complete_when_only_the_question_about_their_clients_was_refused() {
        let poll = StateSourceCoverage::collected("sessions".into(), 3);
        assert!(poll.unread_client_waits_message().is_none());
        assert!(serde_json::to_value(&poll).unwrap().get("unread_client_waits").is_none());
        let refused = SourceRefusal::missing_right(&[crate::error::DeclaredRight::everywhere("SEE CLIENTS")]);
        let refused = UnreadAnswer::Refused(Box::new(refused));
        let unread = poll.with_unread_client_waits(Some(refused.clone()));
        assert!(unread.is_valid() && unread.fully_observed());
        let said = unread.missing_rows_message().unwrap().render();
        assert!(said.starts_with("Some requests run for long"), "{said}");
        assert!(said.contains("the right SEE CLIENTS"), "{said}");
        let nobody = StateSourceCoverage::collected("sessions".into(), 0);
        assert!(!nobody.with_unread_client_waits(Some(refused)).is_valid(), "nobody was there to wait");
    }

    #[test]
    fn a_list_of_indexes_stays_complete_when_only_their_use_was_refused() {
        let list = StateSourceCoverage::collected("indexes".into(), 3);
        assert!(list.unread_use_message().is_none());
        assert!(serde_json::to_value(&list).unwrap().get("unread_use").is_none());
        let refused = SourceRefusal::missing_right(&[crate::error::DeclaredRight::everywhere("SEE USE")]);
        let unread = list.with_unread_use(Some(UnreadAnswer::Refused(Box::new(refused.clone()))));
        assert!(unread.is_valid() && unread.fully_observed(), "an index that isn't in it doesn't exist");
        let outcome = read_outcome(&unread, 3, true).unwrap();
        assert_eq!(outcome.state, SourceState::Collected);
        let said = outcome.reason_text().unwrap();
        assert!(said.starts_with("The server didn't show how often the indexes are used"), "{said}");
        assert!(said.contains("the right SEE USE"), "{said}");
        let none = StateSourceCoverage::collected("indexes".into(), 0);
        assert!(!none.with_unread_use(Some(UnreadAnswer::Refused(Box::new(refused)))).is_valid());
    }

    #[test]
    fn sessions_stay_complete_when_only_the_sql_of_their_statements_was_not_read() {
        let mut poll = StateSourceCoverage::collected("sessions".into(), 3);
        assert!(serde_json::to_value(&poll).unwrap().get("unread_texts").is_none());
        poll.unread_texts = Some(UnreadAnswer::Stopped(CollectionStop::TimedOut));
        assert!(poll.is_valid() && poll.fully_observed());
        let outcome = read_outcome(&poll, 3, true).unwrap();
        assert_eq!(outcome.state, SourceState::Collected);
        let words = "Some statements are still without their SQL, because it wasn't read.";
        assert_eq!(outcome.reason_text().unwrap(), format!("{words} {}", CollectionStop::TimedOut.message().render()));
        poll.records = 0;
        assert!(!poll.is_valid(), "nobody was there to show a statement");
    }

    #[test]
    fn a_server_with_too_many_possible_locks_is_named_and_its_sessions_stay_complete() {
        let locks = |possible_locks| Some(UnreadLockWaits { possible_locks, limit: 350_000 });
        let poll = StateSourceCoverage::collected("sessions".into(), 3);
        let unread = poll.clone().with_unread_lock_waits(locks(640_000));
        assert!(unread.is_valid() && unread.fully_observed());
        let outcome = read_outcome(&unread, 3, true).unwrap();
        assert_eq!(outcome.state, SourceState::Collected);
        assert_eq!(
            outcome.reason_text().unwrap(),
            "The start of the lock waits wasn't read. This server can hold 640K locks, and one read may go through at most 350K of them, so that it doesn't hold up other sessions."
        );
        assert!(read_outcome(&poll, 3, true).unwrap().reason.is_none());
        for (records, possible, valid) in [(3, 350_001, true), (3, 350_000, false), (0, 350_001, false)] {
            let poll = StateSourceCoverage::collected("sessions".into(), records);
            assert_eq!(poll.with_unread_lock_waits(locks(possible)).is_valid(), valid, "{records} {possible}");
        }
        assert!(serde_json::to_value(poll).unwrap().get("unread_lock_waits").is_none());
    }

    const PRIMARY: Source =
        Source { name: "Custom stats", reads: "custom statistics", delivers: &[Capability::TableStats], needs: &[] };
    const SECONDARY: Source = Source { name: "Custom_stats", ..PRIMARY };

    #[test]
    fn a_read_of_the_costliest_entries_says_how_many_there_are() {
        let read = |read, of| {
            let part = SourcePart::Costliest(CostliestPart { read, of });
            StateSourceCoverage::collected("sys.dm_exec_query_stats".into(), 2).with_part(Some(part))
        };
        let source = read(2, 4_900);
        assert!(source.is_valid() && !source.fully_observed());
        let outcome = read_outcome(&source, 2, true).unwrap();
        assert_eq!(outcome.state, SourceState::Partial);
        assert_eq!(
            outcome.reason_text().unwrap(),
            "Culprit read 2 of the 4.9K entries of sys.dm_exec_query_stats, beginning with those that cost the most."
        );
        assert!(!read(4_900, 4_900).is_valid(), "all of them are no part");
        assert!(serde_json::to_value(source.with_part(None)).unwrap().get("costliest").is_none());
    }

    #[test]
    fn a_capped_read_reports_its_precise_omission_instead_of_also_claiming_a_prefix() {
        let failures = FailureKindsPart { read: 2, of: 5, enough_left_out: 1 };
        let log = UnreadLog::Before { time: "2026-10-11T12:00:00Z".into() };
        let count = UnreadCount { column: "calls".into(), rows: 3, rows_left_out: true };
        let capped = |name: &str, stopped| StateSourceCoverage {
            stopped: Some(stopped),
            ..StateSourceCoverage::observed(name.into(), 2, false)
        };
        let kinds = capped("failures", CollectionStop::RowLimit).with_part(Some(SourcePart::FailureKinds(failures)));
        let entries = StateSourceCoverage {
            unread_log: Some(Box::new(log.clone())),
            ..capped("entries", CollectionStop::ByteLimit)
        };
        let counts = capped("statistics", CollectionStop::RowLimit).with_unread_counts(vec![count.clone()]);
        for (coverage, omission) in [
            (kinds, failures.message("failures")),
            (entries, log.message("entries")),
            (counts, count.message("statistics")),
        ] {
            assert!(coverage.is_valid(), "{coverage:?}");
            let outcome = read_outcome(&coverage, 2, true).unwrap();
            assert_eq!(outcome.state, SourceState::Partial);
            assert_eq!(outcome.reason_text().unwrap(), omission.render());
        }
    }

    #[test]
    fn a_read_of_the_most_frequent_failures_says_how_many_kinds_it_left_out() {
        let read = |read, of, enough_left_out| {
            let part = SourcePart::FailureKinds(FailureKindsPart { read, of, enough_left_out });
            StateSourceCoverage::observed("system.query_log.exceptions".into(), 128, false).with_part(Some(part))
        };
        let words = "Culprit read 128 of the 300 kinds of failure in system.query_log.exceptions, beginning with those that \
                     are frequent enough for an incident.";
        let source = read(128, 300, 0);
        assert!(source.is_valid() && !source.fully_observed());
        assert_eq!(read_outcome(&source, 128, true).unwrap().reason_text().unwrap(), words);
        let outcome = read_outcome(&read(128, 300, 172), 128, true).unwrap();
        let both = outcome.reason_text().unwrap();
        let left_out = "172 of those left out are frequent enough for an incident too. None was opened for them.";
        assert!(both.starts_with(words) && both.ends_with(left_out), "{both}");
        for impossible in [read(300, 300, 0), read(301, 300, 0), read(128, 300, 173)] {
            assert!(!impossible.is_valid(), "{impossible:?}");
        }
        assert!(serde_json::to_value(source.with_part(None)).unwrap().get("failure_kinds").is_none());
    }

    #[test]
    fn a_read_whose_list_of_entries_ended_early_says_that_there_are_at_least_so_many() {
        let read = |read, of| {
            let part = SourcePart::CostliestOfMore(CostliestPart { read, of });
            StateSourceCoverage::collected("sys.dm_exec_query_stats".into(), 2).with_part(Some(part))
        };
        let source = read(2, 900);
        assert!(source.is_valid() && !source.fully_observed() && source.has_more_than_listed());
        assert_eq!(
            source.missing_rows_message().unwrap().render(),
            "Culprit read 2 of at least 900 entries of sys.dm_exec_query_stats, beginning with those that cost the most."
        );
        assert!(read(2, 2).is_valid(), "the list itself has left something out");
        assert!(!read(3, 2).is_valid());
        let counted = SourcePart::Costliest(CostliestPart { read: 2, of: 900 });
        let counted = StateSourceCoverage::collected("sys.dm_exec_query_stats".into(), 2).with_part(Some(counted));
        assert!(!counted.has_more_than_listed());
    }

    #[test]
    fn a_full_list_of_statements_lacks_only_the_calls_that_it_has_missed_since_the_read_before() {
        let read = |calls, since_read_before, costliest| {
            let calls = CallsWithoutEntry { calls, since_read_before };
            StateSourceCoverage::collected("digests".into(), 2)
                .with_part(Some(SourcePart::FullList { calls, costliest }))
        };
        let said = |source: &StateSourceCoverage| source.missing_rows_message().unwrap().render();
        let full = "The list of statements in digests is full. The server has counted 7 calls across all its databases \
                    without saying of which statement";
        for (since, complete, text) in [
            (None, false, format!("{full}.")),
            (Some(3), false, format!("{full}, 3 of them since the read before.")),
            (Some(0), true, format!("{full}, 0 of them since the read before.")),
        ] {
            let source = read(7, since, None);
            assert!(source.is_valid());
            assert_eq!((source.fully_observed(), said(&source)), (complete, text));
        }
        let chosen = Some(CostliestPart { read: 2, of: 9 });
        let source = read(7, Some(0), chosen);
        assert!(source.is_valid() && !source.fully_observed());
        assert!(said(&source).starts_with("Culprit read 2 of the 9 entries of digests"));
        assert!(!read(0, None, None).is_valid(), "without such a call the list isn't full");
        assert!(!read(7, Some(8), None).is_valid());
        let mut hidden = read(7, Some(3), None);
        (hidden.state, hidden.complete_scope) = (SourceState::Collected, true);
        assert!(!hidden.is_valid(), "a list that lacks something isn't complete");
    }

    #[test]
    fn a_list_stays_whole_although_the_server_keeps_no_text_for_what_clients_had_prepared() {
        let prepared = |runs, time_us, since, rest| {
            let runs = Box::new(PreparedRuns { runs, time_us, other_time_us: 1_000_000, since });
            StateSourceCoverage::collected("digests".into(), 2)
                .with_part(Some(SourcePart::WithoutPrepared { runs, rest }))
        };
        let said = |source: &StateSourceCoverage| source.missing_rows_message().unwrap().render();
        let source = prepared(1_200, 3_000_000, None, None);
        assert!(source.is_valid() && source.fully_observed() && !source.lacks_rows_without_a_reason());
        let words = "Clients ran prepared statements 1,200 times. The server keeps no text for them. They took 3.0 s, 75% of \
                     the time of all statements that it has counted.";
        assert_eq!(said(&source), words);
        assert_eq!(read_outcome(&source, 2, true).unwrap().state, SourceState::Collected);
        let at = UtcInstant::parse("2026-12-01T10:00:00Z").unwrap();
        let later = said(&prepared(1_200, 3_000_000, Some(at), None));
        assert!(
            later.starts_with("Since 2026-12-01T10:00:00Z, clients ran prepared statements 1,200 times."),
            "{later}"
        );
        let costliest = SourcePart::Costliest(CostliestPart { read: 2, of: 9 });
        let source = prepared(1_200, 3_000_000, None, Some(Box::new(costliest)));
        assert!(source.is_valid() && !source.fully_observed());
        assert!(said(&source).starts_with("Culprit read 2 of the 9 entries") && said(&source).ends_with(words));
        assert!(!prepared(0, 0, None, None).is_valid(), "without a run nothing is missing");
        let mut unread = prepared(5, 7, None, None);
        (unread.state, unread.records, unread.complete_scope) = (SourceState::Unavailable, 0, false);
        assert!(!unread.is_valid(), "nobody knows what is missing from a list that nobody read");
        let wire = serde_json::to_value(StateSourceCoverage::collected("digests".into(), 2)).unwrap();
        assert!(wire.get("prepared_runs").is_none());
    }

    #[test]
    fn prepared_runs_since_an_earlier_look_need_counters_that_went_on() {
        let runs = |runs, time_us, other_time_us| PreparedRuns { runs, time_us, other_time_us, since: None };
        let at = UtcInstant::parse("2026-12-01T10:00:00Z").unwrap();
        let (earlier, since) = (runs(10, 300, 900), Some(at.clone()));
        let later = |now: PreparedRuns| now.since_then(&earlier, at.clone());
        assert_eq!(later(runs(14, 700, 1_900)), Some(PreparedRuns { since: since.clone(), ..runs(4, 400, 1_000) }));
        assert_eq!(later(runs(9, 299, 900)), Some(PreparedRuns { since, ..runs(0, 0, 0) }));
        assert_eq!(later(runs(14, 700, 899)), None, "somebody has emptied the counters");
    }

    #[test]
    fn stopped_reads_retain_the_same_reason_in_notes_and_outcomes() {
        for stop in [
            CollectionStop::TimedOut,
            CollectionStop::CancellationUnconfirmed,
            CollectionStop::SourceNotReady,
            CollectionStop::ClockMovedBack,
            CollectionStop::DatabaseUnavailable,
            CollectionStop::AdmissionExpired,
            CollectionStop::AfterSlowPart,
            CollectionStop::NoConnection,
            CollectionStop::RowLimit,
        ] {
            let error = stop.error();
            assert_eq!(CollectionStop::from_error(&error), stop);
            assert_eq!(error.message_source(), stop.message());
            let timeout = stop == CollectionStop::TimedOut;
            assert_eq!(error.code, if timeout { ErrorCode::Timeout } else { ErrorCode::QueryFailed });
            assert_eq!(error.hint_source().is_some(), timeout);
            let mut coverage = Coverage::default();
            assert!(coverage.read::<()>(&PRIMARY, Err(error)).is_none());
            let (_, _, notes, outcomes) = coverage.into_parts();
            assert_eq!(notes[0].message.source(), Some(&stop.message()));
            assert_eq!(outcomes[0].reason.as_ref(), Some(&notes[0].message));
            assert_eq!(outcomes[0].state, SourceState::Unavailable);
        }
    }

    #[cfg(not(culprit_browser_catalog))]
    #[test]
    fn delivery_and_outbox_errors_retain_their_distinct_catalog_sources() {
        use crate::error_detail::{DeliveryProblem, OutboxProblem};
        let delivery = DeliveryProblem::Integrity.error();
        let outbox = OutboxProblem::Integrity.error();
        assert_eq!(delivery.code, ErrorCode::QueryFailed);
        assert_eq!(outbox.code, ErrorCode::QueryFailed);
        assert_eq!(delivery.detail, Some(crate::ErrorDetail::Delivery(DeliveryProblem::Integrity)));
        assert_eq!(outbox.detail, Some(crate::ErrorDetail::Outbox(OutboxProblem::Integrity)));
        assert_eq!(delivery.message_source(), crate::message!("delivery.integrity"));
        assert_eq!(outbox.message_source(), crate::message!("outbox.integrity"));
        assert_eq!(delivery.message, delivery.message_source().render());
        assert_eq!(outbox.message, outbox.message_source().render());
    }

    #[test]
    fn complete_coverage_keeps_source_spelling_and_distinguishes_empty_from_absence() {
        let mut coverage = Coverage::default();
        assert_eq!(coverage.read_rows::<u64>(&PRIMARY, Ok(Vec::new())), Some(Vec::new()));
        let (_, _, _, outcomes) = coverage.into_parts();
        assert_eq!(source_outcome(&outcomes, SECONDARY.name).unwrap().state, SourceState::Empty);
        assert_eq!(source_problem(&outcomes, &[SECONDARY.name, "never read"]), None);
        assert!(source_outcome(&outcomes, "never read").is_none());
        assert_eq!(
            serde_json::to_string(&outcomes).unwrap(),
            r#"[{"source":"Custom stats","state":"empty","reason":null}]"#
        );
    }

    /// SQL Server and ClickHouse only say for how long they have run. Two polls of one process may not differ by that.
    #[test]
    fn two_reads_of_one_process_name_the_same_start() {
        let read = |started: &str| {
            StateSourceCoverage::collected("sessions".into(), 1).with_server_start(UtcInstant::parse(started).ok())
        };
        let first = read("2026-10-01T03:12:07.102Z");
        assert_eq!(first, read("2026-10-01T03:12:07.988Z"));
        assert_eq!(first.server_started_at, UtcInstant::parse("2026-10-01T03:12:07Z").ok());
    }

    #[test]
    fn merging_parts_keeps_failures_and_only_removes_missing_delivered_capabilities() {
        let mut first = Coverage::with(vec![Capability::TableStats], Vec::new());
        first.recorded(&PRIMARY, SourceState::Collected, None);
        let mut second = Coverage::default();
        second.source_failed(&SECONDARY, &Error::internal("read stopped"));
        first.merge(second);
        let (have, missing, notes, outcomes) = first.into_parts();
        assert_eq!(have, [Capability::TableStats]);
        assert!(missing.is_empty());
        assert_eq!(notes.len(), 1);
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].state, SourceState::Partial);
        assert_eq!(outcomes[0].source.as_str(), PRIMARY.name);
        assert_eq!(source_problem(&outcomes, &[PRIMARY.name]).as_deref(), Some("read stopped"));
    }
}
