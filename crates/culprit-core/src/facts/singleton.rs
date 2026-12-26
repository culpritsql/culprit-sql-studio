//! Binding and admission for unkeyed, single-read snapshot observations.
//! Keyed samples and recorded histories are separate populations.

use super::{EngineFact, NativeFact, NativeSlot};
use crate::ProviderAcquisitionSummary;
use crate::observation::PROVIDER_ACQUISITION;
use crate::telemetry::MaintenanceProgressSnapshot;
use crate::telemetry::StatementCounterSnapshot;
use crate::{Observation, ObservationBody, SnapshotDraft};
use culprit_model::catalog::IndexUsageScope;
use culprit_model::{EngineId, EngineOwners, MeasurementScope, posture::PostureSnapshot};
use culprit_model::{EngineRefusal, Result};
use culprit_protocol::{
    own_rows::{Lends, LendsMut},
    own_scan::{HostScan, Place, ScanFacts},
};
use std::collections::HashSet;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Slot {
    IndexUsage,
    Posture,
    StatementWork,
    ProviderAcquisition,
    Native(NativeSlot),
}

impl ObservationBody {
    fn snapshot_binding(&self) -> Option<(Slot, &str, MeasurementScope)> {
        let (slot, source) = match self {
            Self::IndexUsageScope(_) => (Slot::IndexUsage, culprit_model::coverage::sources::INDEXES),
            Self::Posture(_) => (Slot::Posture, culprit_model::posture::POSTURE_SOURCE),
            Self::StatementWork(read) => (Slot::StatementWork, read.source.as_str()),
            Self::ProviderAcquisition(_) => (Slot::ProviderAcquisition, PROVIDER_ACQUISITION),
            Self::Engine(fact) => {
                let (native, source, scope) = fact.snapshot_binding()?;
                return Some((Slot::Native(native), source, scope));
            }
            _ => return None,
        };
        Some((slot, source, MeasurementScope::Database))
    }
}

pub(crate) fn validate_snapshot_facts(rows: &[Observation]) -> Result<()> {
    let mut occupied = HashSet::new();
    for row in rows {
        let Some((slot, source, scope)) = row.body.snapshot_binding() else {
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
    fn single_position(&self, select: impl Fn(&ObservationBody) -> bool) -> Result<Option<usize>> {
        let mut selected = None;
        for (index, row) in self.observations.iter().enumerate() {
            if !select(&row.body) {
                continue;
            }
            let (_, source, scope) = row.body.snapshot_binding().ok_or(EngineRefusal::InvalidSource)?;
            if selected.is_some()
                || !row.is_snapshot_envelope(source, scope)
                || row.body.engine_fact().is_some_and(|fact| fact.engine() != self.server.engine)
            {
                return Err(EngineRefusal::InvalidSource.into());
            }
            selected = Some(index);
        }
        Ok(selected)
    }

    fn single_body(&self, select: impl Fn(&ObservationBody) -> bool) -> Result<Option<&ObservationBody>> {
        Ok(self.single_position(select)?.map(|index| &self.observations[index].body))
    }

    fn single_body_mut(&mut self, select: impl Fn(&ObservationBody) -> bool) -> Result<Option<&mut ObservationBody>> {
        Ok(self.single_position(select)?.map(|index| &mut self.observations[index].body))
    }

    fn take_body(&mut self, select: impl Fn(&ObservationBody) -> bool) -> Result<Option<ObservationBody>> {
        Ok(self.single_position(select)?.map(|index| self.observations.remove(index).body))
    }

    pub(super) fn singleton(&self, select: impl Fn(&EngineFact) -> bool) -> Result<Option<&EngineFact>> {
        Ok(self.single_body(|body| body.engine_fact().is_some_and(&select))?.and_then(ObservationBody::engine_fact))
    }

    pub(super) fn singleton_mut(&mut self, select: impl Fn(&EngineFact) -> bool) -> Result<Option<&mut EngineFact>> {
        Ok(self
            .single_body_mut(|body| body.engine_fact().is_some_and(&select))?
            .and_then(ObservationBody::engine_fact_mut))
    }

    pub(super) fn take_singleton(&mut self, select: Select) -> Result<Option<EngineFact>> {
        match self.take_body(|body| body.engine_fact().is_some_and(select))? {
            Some(ObservationBody::Engine(fact)) => Ok(Some(fact)),
            _ => Ok(None),
        }
    }

    /// Validate a replacement before removing any originals. An explicit clear
    /// or a valid replacement also repairs duplicate entries in a draft.
    fn replace_body(
        &mut self,
        select: impl Fn(&ObservationBody) -> bool,
        value: Option<ObservationBody>,
    ) -> Result<()> {
        let replacement = if let Some(body) = value {
            if !select(&body) {
                return Err(EngineRefusal::InvalidSource.into());
            }
            let (_, source, scope) = body.snapshot_binding().ok_or(EngineRefusal::InvalidSource)?;
            Some(Observation::new(source.to_owned(), scope, body))
        } else {
            None
        };
        self.observations.retain(|row| !select(&row.body));
        self.observations.extend(replacement);
        Ok(())
    }

    fn try_replace_singleton(&mut self, select: impl Fn(&EngineFact) -> bool, value: Option<EngineFact>) -> Result<()> {
        if value.as_ref().is_some_and(|fact| fact.engine() != self.server.engine) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        self.replace_body(|body| body.engine_fact().is_some_and(&select), value.map(ObservationBody::Engine))
    }

    /// Put a fact that an engine made of a saved capture in its own place, instead of an earlier one.
    pub(crate) fn set_own_fact(&mut self, fact: EngineFact) -> Result<()> {
        let (place, ..) = fact.snapshot_binding().ok_or(EngineRefusal::InvalidSource)?;
        self.try_replace_singleton(|other| other.snapshot_binding().is_some_and(|(slot, ..)| slot == place), Some(fact))
    }

    pub(super) fn replace_singleton<T: NativeFact>(
        &mut self,
        select: impl Fn(&EngineFact) -> bool,
        value: Option<T>,
    ) -> Result<()> {
        if value.is_none() && T::ENGINE != self.server.engine {
            return Err(EngineRefusal::InvalidSource.into());
        }
        self.try_replace_singleton(select, value.map(Into::into))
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

impl HostScan for SnapshotDraft {
    type Row = Observation;
}

/// Lend each engine its own facts without naming the engine.
impl<Own> ScanFacts<Own> for SnapshotDraft
where
    EngineFact: LendsMut<Own>,
    Own: Into<EngineFact> + EngineOwners<EngineId>,
{
    fn facts<'a>(&'a self) -> impl Iterator<Item = &'a Own>
    where
        Own: 'a,
    {
        self.observations.iter().filter_map(|row| row.body.engine_fact()?.lend())
    }

    fn place(&self, place: Place<'_, Own>) -> Result<Option<&Own>> {
        Ok(self.singleton(|fact| belongs_in(&place, fact))?.and_then(Lends::lend))
    }

    fn place_mut(&mut self, place: Place<'_, Own>) -> Result<Option<&mut Own>> {
        Ok(self.singleton_mut(|fact| belongs_in(&place, fact))?.and_then(LendsMut::lend_mut))
    }

    fn fill(&mut self, place: Place<'_, Own>, fact: Option<Own>) -> Result<()> {
        self.replace_singleton(|other| belongs_in(&place, other), fact)
    }

    fn add(&mut self, source: &str, scope: MeasurementScope, fact: Own) {
        self.observations.push(Observation::new(source, scope, ObservationBody::Engine(fact.into())));
    }

    fn remove(&mut self, unwanted: &dyn Fn(&Own) -> bool) {
        self.observations.retain(|row| !row.body.engine_fact().and_then(Lends::lend).is_some_and(unwanted));
    }
}

fn belongs_in<Own>(place: &Place<'_, Own>, fact: &EngineFact) -> bool
where
    EngineFact: Lends<Own>,
{
    match place {
        Place::Jobs => fact.is_jobs_fact(),
        Place::Failures => fact.is_native_failures_fact(),
        Place::Own(rule) => fact.lend().is_some_and(rule),
    }
}

macro_rules! shared_field {
    ($variant:ident($ty:ty) => $get:ident, set $set:ident $(, edit $edit:ident)? $(, take $take:ident)?) => {
        impl SnapshotDraft {
            pub fn $get(&self) -> Option<&$ty> {
                match self.single_body(|body| matches!(body, ObservationBody::$variant(_))).ok()?? {
                    ObservationBody::$variant(value) => Some(value),
                    _ => None,
                }
            }

            pub fn $set(&mut self, value: Option<Box<$ty>>) {
                self.replace_body(
                    |body| matches!(body, ObservationBody::$variant(_)),
                    value.map(ObservationBody::$variant),
                ).expect("typed snapshot setter must supply its registered variant");
            }

            $(
                pub fn $edit(&mut self) -> Option<&mut $ty> {
                    match self.single_body_mut(|body| matches!(body, ObservationBody::$variant(_))).ok()?? {
                        ObservationBody::$variant(value) => Some(value),
                        _ => None,
                    }
                }
            )?

            $(
                pub fn $take(&mut self) -> Option<Box<$ty>> {
                    match self.take_body(|body| matches!(body, ObservationBody::$variant(_))).ok()?? {
                        ObservationBody::$variant(value) => Some(value),
                        _ => None,
                    }
                }
            )?
        }
    };
}

shared_field!(Posture(PostureSnapshot) => posture, set set_posture, edit posture_mut);
shared_field!(StatementWork(StatementCounterSnapshot) => statement_work, set set_statement_work, edit statement_work_mut, take take_statement_work);
shared_field!(ProviderAcquisition(ProviderAcquisitionSummary) => provider_acquisition, set set_provider_acquisition);

impl SnapshotDraft {
    pub fn index_usage_scope(&self) -> Option<IndexUsageScope> {
        match self.single_body(|body| matches!(body, ObservationBody::IndexUsageScope(_))).ok()?? {
            ObservationBody::IndexUsageScope(scope) => Some(*scope),
            _ => None,
        }
    }

    pub fn set_index_usage_scope(&mut self, value: Option<IndexUsageScope>) {
        self.replace_body(
            |body| matches!(body, ObservationBody::IndexUsageScope(_)),
            value.map(ObservationBody::IndexUsageScope),
        )
        .expect("the index usage field is registered");
    }

    pub fn posture_or_insert_default(&mut self) -> Result<&mut PostureSnapshot> {
        let index = match self.single_position(|body| matches!(body, ObservationBody::Posture(_)))? {
            Some(index) => index,
            None => {
                let index = self.observations.len();
                self.set_posture(Some(Box::default()));
                index
            }
        };
        match &mut self.observations[index].body {
            ObservationBody::Posture(value) => Ok(value),
            _ => Err(EngineRefusal::InvalidSource.into()),
        }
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
                $crate::facts::singleton::snapshot_field!(@select $owner, $fact::$variant $(, $($select)::+)?);
        }

        pub fn $get(snapshot: &Snapshot) -> Option<&$ty> {
            match snapshot.singleton($get::SELECT).ok()?? {
                $crate::facts::EngineFact::$owner($fact::$variant(value)) => Some(value),
                _ => None,
            }
        }

        $(
            $(#[$edit_attr])*
            pub fn $edit(snapshot: &mut Snapshot) -> Option<&mut $ty> {
                match snapshot.singleton_mut($get::SELECT).ok()?? {
                    $crate::facts::EngineFact::$owner($fact::$variant(value)) => Some(value),
                    _ => None,
                }
            }
        )?

        $(
            pub fn $take(snapshot: &mut Snapshot) -> Option<Box<$ty>> {
                match snapshot.take_singleton($get::SELECT).ok()?? {
                    $crate::facts::EngineFact::$owner($fact::$variant(value)) => Some(value),
                    _ => None,
                }
            }
        )?

        $(
            $(#[$set_attr])*
            pub fn $set(snapshot: &mut Snapshot, value: Option<$input>) -> culprit_model::Result<()> {
                snapshot.replace_singleton(
                    $get::SELECT,
                    value.map(Into::into).map($fact::$variant),
                )
            }
        )?
    };
    (@select $owner:ident, $fact:ident::$variant:ident) => {
        |fact| matches!(fact, $crate::facts::EngineFact::$owner(super::$fact::$variant(_)))
    };
    (@select $owner:ident, $fact:ident::$variant:ident, $($select:ident)::+) => {
        super::$($select)::+
    };
}

pub(super) use snapshot_field;
