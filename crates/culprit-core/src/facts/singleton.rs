//! Binding and admission for unkeyed, single-read snapshot observations.
//! Keyed samples and recorded histories are separate populations.

use super::{EngineFact, MssqlFact, MysqlFact, PostgresFact, SqliteFact, YugabyteFact};
use crate::telemetry::MaintenanceProgressSnapshot;
use crate::{Observation, ObservationBody, SnapshotDraft};
use culprit_model::{EngineRefusal, Result};
use std::collections::HashSet;
use std::mem::Discriminant;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum SnapshotSlot {
    Jobs,
    NativeFailures,
    Maintenance,
    Mssql(Discriminant<MssqlFact>),
    Mysql(Discriminant<MysqlFact>),
    Postgres(Discriminant<PostgresFact>),
    Yugabyte(Discriminant<YugabyteFact<MaintenanceProgressSnapshot>>),
    Sqlite(Discriminant<SqliteFact>),
}

pub(crate) fn validate_snapshot_facts(rows: &[Observation]) -> Result<()> {
    let mut occupied = HashSet::new();
    for row in rows {
        let Some((slot, source, scope)) = row.body.engine_fact().and_then(EngineFact::snapshot_binding) else {
            continue;
        };
        if !row.is_snapshot_envelope(source, scope) || !occupied.insert(slot) {
            return Err(EngineRefusal::InvalidSource.into());
        }
    }
    Ok(())
}

pub(super) type Select = fn(&EngineFact) -> bool;

pub(super) fn is_maintenance(fact: &EngineFact) -> bool {
    fact.maintenance_progress().is_some()
}

impl SnapshotDraft {
    /// A draft can be inspected before admission. Check the original envelope
    /// and competing rows before lending, editing or taking a selected value.
    fn locate_singleton(&self, select: Select) -> Result<Option<(usize, &EngineFact)>> {
        let mut selected = None;
        for (index, row) in self.observations.iter().enumerate() {
            let Some(fact) = row.body.engine_fact().filter(|fact| select(fact)) else { continue };
            let (source, scope) = fact.singleton_envelope().ok_or(EngineRefusal::InvalidSource)?;
            if selected.is_some() || !row.is_snapshot_envelope(source, scope) {
                return Err(EngineRefusal::InvalidSource.into());
            }
            selected = Some((index, fact));
        }
        Ok(selected)
    }

    pub(super) fn singleton(&self, select: Select) -> Result<Option<&EngineFact>> {
        Ok(self.locate_singleton(select)?.map(|(_, fact)| fact))
    }

    pub(super) fn singleton_mut(&mut self, select: Select) -> Result<Option<&mut EngineFact>> {
        let Some((index, _)) = self.locate_singleton(select)? else { return Ok(None) };
        Ok(self.observations[index].body.engine_fact_mut())
    }

    pub(super) fn take_singleton(&mut self, select: Select) -> Result<Option<EngineFact>> {
        let Some((index, _)) = self.locate_singleton(select)? else { return Ok(None) };
        let ObservationBody::Engine(fact) = self.observations.remove(index).body else {
            return Err(EngineRefusal::InvalidSource.into());
        };
        Ok(Some(fact))
    }

    /// Validate a replacement before removing any originals. An explicit clear
    /// or a valid replacement also repairs duplicate entries in a draft.
    fn try_replace_singleton(&mut self, select: Select, value: Option<EngineFact>) -> Result<()> {
        let replacement = if let Some(fact) = value {
            if !select(&fact) {
                return Err(EngineRefusal::InvalidSource.into());
            }
            let (source, scope) = fact.singleton_envelope().ok_or(EngineRefusal::InvalidSource)?;
            Some(Observation::new(source.to_owned(), scope, ObservationBody::Engine(fact)))
        } else {
            None
        };
        self.observations.retain(|row| !row.body.engine_fact().is_some_and(select));
        self.observations.extend(replacement);
        Ok(())
    }

    pub(super) fn replace_singleton(&mut self, select: Select, value: Option<impl Into<EngineFact>>) {
        self.try_replace_singleton(select, value.map(Into::into))
            .expect("typed snapshot setter must supply its registered variant");
    }

    pub fn jobs_fact(&self) -> Result<Option<&EngineFact>> {
        self.singleton(EngineFact::is_jobs_fact)
    }

    pub fn jobs_fact_mut(&mut self) -> Option<&mut EngineFact> {
        self.singleton_mut(EngineFact::is_jobs_fact).ok()?
    }

    pub fn set_jobs_fact(&mut self, value: Option<EngineFact>) -> Result<()> {
        self.try_replace_singleton(EngineFact::is_jobs_fact, value)
    }

    pub fn native_failures_fact(&self) -> Result<Option<&EngineFact>> {
        self.singleton(EngineFact::is_native_failures_fact)
    }

    pub fn set_native_failures_fact(&mut self, value: Option<EngineFact>) -> Result<()> {
        self.try_replace_singleton(EngineFact::is_native_failures_fact, value)
    }

    pub fn maintenance_progress(&self) -> Option<&MaintenanceProgressSnapshot> {
        self.singleton(is_maintenance).ok()??.maintenance_progress()
    }

    pub fn maintenance_progress_mut(&mut self) -> Option<&mut MaintenanceProgressSnapshot> {
        self.singleton_mut(is_maintenance).ok()??.maintenance_progress_mut()
    }
}

/// Declare the native variant once for every supported operation. Fields with
/// the same Rust payload (for example memory clerks and log components) are
/// distinguished by the variant, never a caller-provided label.
macro_rules! snapshot_field {
    ($owner:ident, $fact:ident::$variant:ident($ty:ty) => $get:ident
        $(, via $($select:ident)::+)?
        $(, edit $(#[$edit_attr:meta])* $edit:ident)?
        $(, take $take:ident)?
        $(, set $(#[$set_attr:meta])* $set:ident($input:ty))?
    ) => {
        mod $get {
            pub(super) const SELECT: $crate::facts::singleton::Select =
                snapshot_field!(@select $owner, $fact::$variant $(, $($select)::+)?);
        }

        pub fn $get(snapshot: &Snapshot) -> Option<&$ty> {
            match snapshot.singleton($get::SELECT).ok()?? {
                EngineFact::$owner($fact::$variant(value)) => Some(value),
                _ => None,
            }
        }

        $(
            $(#[$edit_attr])*
            pub fn $edit(snapshot: &mut Snapshot) -> Option<&mut $ty> {
                match snapshot.singleton_mut($get::SELECT).ok()?? {
                    EngineFact::$owner($fact::$variant(value)) => Some(value),
                    _ => None,
                }
            }
        )?

        $(
            pub fn $take(snapshot: &mut Snapshot) -> Option<Box<$ty>> {
                match snapshot.take_singleton($get::SELECT).ok()?? {
                    EngineFact::$owner($fact::$variant(value)) => Some(value),
                    _ => None,
                }
            }
        )?

        $(
            $(#[$set_attr])*
            pub fn $set(snapshot: &mut Snapshot, value: Option<$input>) {
                snapshot.replace_singleton(
                    $get::SELECT,
                    value.map(Into::into).map($fact::$variant),
                );
            }
        )?
    };
    (@select $owner:ident, $fact:ident::$variant:ident) => {
        |fact| matches!(fact, super::EngineFact::$owner(super::$fact::$variant(_)))
    };
    (@select $owner:ident, $fact:ident::$variant:ident, $($select:ident)::+) => {
        super::$($select)::+
    };
}

pub(super) use snapshot_field;
