//! How an engine declares an incident that only it has.
//!
//! A kind of incident is one [`DeclaredIncident`] beside its rule, and one line in the engine's list of kinds. Nothing in
//! it has a default, so a kind without a limit or without a word on who is responsible doesn't compile. The kinds that
//! every engine has are declared the same way, with [`SharedIncident`](crate::shared_incident::SharedIncident).
//!
//! What a case keeps of such an incident is an [`IncidentCase`], also beside the rule. [`own_incidents!`] makes the
//! engine's list of them.

use crate::{
    incident_limit::{Extent, IncidentLimit},
    named_parts::{Names, named_by},
};
use culprit_model::{NativeQueryIdentity, i18n::Message};
use culprit_protocol::{
    NativeRecordIdentity,
    derived_diagnosis::responsibility::{Named, Responsibility},
    diagnostic_revision::{IncidentRecovery, Moment, TroubleOf},
    own_incidents::{IncidentDetail, OwnIncident},
    recipes::{Asks, CaseReads, Opener},
};
use std::marker::PhantomData;

/// Everything that its engine says about one kind of incident. `Seen` is what the rule looks at. `When` is how the time of
/// a kind that was over at once is found, and `Infallible` where nothing would look for it.
pub struct DeclaredIncident<Seen: ?Sized + 'static, Words, When> {
    pub of: TroubleOf,
    /// What can show it first. A read says which rows it brings if there are more than it may bring.
    pub opened_by: &'static [Opener],
    /// What the collector asks the server about such a case.
    pub asks: Asks,
    /// From when on it opens an incident.
    pub limit: IncidentLimit,
    /// Who or what can be responsible for it and what shows that, or why nobody can say it.
    pub responsible: Responsibility,
    /// How its row or its case names each suspect that `responsible` has. Empty if only a further question or the polls can.
    pub names: &'static [Names<Seen>],
    /// How a later read shows that it's over, and what a restart of the server does to it.
    pub over: IncidentRecovery<When>,
    /// The rule: whether this shows the trouble, and how far it goes. A trouble that nothing here measures has an empty
    /// extent, and then only a limit that needs no measure lets it open.
    pub shown_by: fn(&Seen) -> Option<Extent>,
    pub words: Words,
}

impl<Seen: ?Sized + 'static, Words, When> DeclaredIncident<Seen, Words, When> {
    /// What this kind has to do with the reads of its engine.
    pub const fn reads(&self) -> CaseReads {
        CaseReads { opened_by: self.opened_by, asks: self.asks }
    }
}

/// What a case is called, and what to do about it.
pub struct CaseWords<Case: ?Sized> {
    pub title: fn(&Case) -> Message,
    pub next_step: fn(&Case) -> Message,
    pub verify: fn(&Case) -> Message,
}

/// When a case happened.
pub enum HappenedAt<Case: IncidentCase + ?Sized> {
    /// The case keeps it.
    Kept(fn(&Case) -> Moment),
    /// Only its row says it.
    OnItsRow(fn(&DatedRowOf<Case>) -> Option<Moment>),
}

pub type CaseKind<Case> = DeclaredIncident<Case, CaseWords<Case>, HappenedAt<Case>>;

type FamilyOf<Case> = <<Case as IncidentCase>::Incident as OwnIncident>::Family;
type VerdictOf<Case> = <<Case as IncidentCase>::Incident as OwnIncident>::Verdict;
type DatedRowOf<Case> = <<Case as IncidentCase>::Incident as OwnIncident>::DatedRow;

/// What a case keeps of an incident, which is what is saved, and what follows from it for this one case.
pub trait IncidentCase {
    /// The engine's list of incidents that has it.
    type Incident: OwnIncident;

    /// The captures that can hold it.
    fn family(&self) -> FamilyOf<Self>;
    /// Whether a row with this identity can show the incident, also a later one.
    fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool;
    /// Whether the row that opened the incident can have this identity. `accepts_identity` also takes later rows.
    fn can_open_from(&self, identity: &NativeRecordIdentity) -> bool;
    /// To what it happens, so that the next read of it shows the same trouble. `None` if nothing of it can change.
    fn happens_to(&self) -> Option<Vec<&str>>;

    /// The name under which several rows of a read show one incident together. Then the case keeps only what all of them
    /// have in common. `None` if each row is a case of its own.
    fn group_namespace(&self) -> Option<&'static str> {
        None
    }

    /// The statement that it is about.
    fn statement(&self) -> Option<&NativeQueryIdentity> {
        None
    }

    /// So many healthy rows in its source mean that nothing is missing any more.
    fn whole_at(&self) -> Option<u32> {
        None
    }

    /// What it means if the server no longer lists its row.
    fn unlisted(&self) -> Vec<Message> {
        Vec::new()
    }

    fn recorded_details(&self) -> Vec<Message> {
        Vec::new()
    }

    /// What follows from the server's own reason. `None` if this reason doesn't belong to this incident.
    fn explained_by(&self, _: &VerdictOf<Self>) -> Option<IncidentDetail> {
        None
    }
}

/// Another trouble that the record of a case can show, and what is different about it.
pub struct OtherTrouble<Case: IncidentCase + ?Sized> {
    pub limit: IncidentLimit,
    pub responsible: Responsibility,
    pub over: IncidentRecovery<HappenedAt<Case>>,
    pub shown_by: fn(&Case) -> Option<Extent>,
}

/// A case with the declaration of its kind.
pub trait DeclaredCase: IncidentCase + Sized + 'static {
    /// It is there once for each name that a case can have, and so are the reads that open it and what it asks.
    const KIND: CaseKind<Self>;
    /// Nearly always none. If the record doesn't show the trouble of `KIND`, the first one here that it shows is the one.
    const OTHERS: &'static [OtherTrouble<Self>] = &[];

    /// The one that this record shows, if it isn't the trouble of `KIND`.
    fn other(&self) -> Option<&'static OtherTrouble<Self>> {
        if (Self::KIND.shown_by)(self).is_some() {
            return None;
        }
        Self::OTHERS.iter().find(|other| (other.shown_by)(self).is_some())
    }

    /// How far the trouble goes. `None` if the record shows none.
    fn shown(&self) -> Option<Extent> {
        let shown_by = self.other().map_or(Self::KIND.shown_by, |other| other.shown_by);
        shown_by(self)
    }

    fn recovery(&self) -> &'static IncidentRecovery<HappenedAt<Self>> {
        self.other().map_or(&Self::KIND.over, |other| &other.over)
    }
}

/// The fields of a case where the user interface sees its list, so that its type needs no name of its own there.
pub struct Inlined<Case>(PhantomData<Case>);

#[ts_rs::writer]
impl<Case: ts_rs::TS> ts_rs::TS for Inlined<Case> {
    type WithoutGenerics = Case::WithoutGenerics;
    type OptionInnerType = Self;

    fn name(config: &ts_rs::Config) -> String {
        Case::inline(config)
    }

    fn inline(config: &ts_rs::Config) -> String {
        Case::inline(config)
    }

    fn visit_dependencies(visitor: &mut impl ts_rs::TypeVisitor)
    where
        Self: 'static,
    {
        Case::visit_dependencies(visitor);
    }

    fn visit_generics(visitor: &mut impl ts_rs::TypeVisitor)
    where
        Self: 'static,
    {
        Case::visit_dependencies(visitor);
    }
}

/// What an engine's list says about each of its cases, whatever its type is.
pub trait KnownCase: IncidentCase {
    fn is_valid(&self) -> bool;
    fn extent(&self) -> Extent;
    fn asks(&self) -> Asks;
    fn limit(&self) -> IncidentLimit;
    fn responsible(&self) -> Responsibility;
    fn names(&self) -> Vec<Named>;
    fn over(&self) -> IncidentRecovery;
    fn trouble_of(&self) -> TroubleOf;
    fn moment(&self, row: Option<&DatedRowOf<Self>>) -> Option<Moment>;
    fn title(&self) -> Message;
    fn next_step(&self) -> Message;
    fn verify(&self) -> Message;
}

impl<Case: DeclaredCase> KnownCase for Case {
    fn is_valid(&self) -> bool {
        self.shown().is_some()
    }

    fn extent(&self) -> Extent {
        self.shown().unwrap_or_default()
    }

    fn asks(&self) -> Asks {
        Self::KIND.asks
    }

    fn limit(&self) -> IncidentLimit {
        self.other().map_or(Self::KIND.limit, |other| other.limit)
    }

    fn responsible(&self) -> Responsibility {
        self.other().map_or(Self::KIND.responsible, |other| other.responsible)
    }

    fn names(&self) -> Vec<Named> {
        named_by(Self::KIND.names, self)
    }

    fn over(&self) -> IncidentRecovery {
        self.recovery().policy()
    }

    fn trouble_of(&self) -> TroubleOf {
        Self::KIND.of
    }

    fn moment(&self, row: Option<&DatedRowOf<Self>>) -> Option<Moment> {
        match self.recovery().when()? {
            HappenedAt::Kept(moment) => Some(moment(self)),
            HappenedAt::OnItsRow(moment) => moment(row?),
        }
    }

    fn title(&self) -> Message {
        (Self::KIND.words.title)(self)
    }

    fn next_step(&self) -> Message {
        (Self::KIND.words.next_step)(self)
    }

    fn verify(&self) -> Message {
        (Self::KIND.words.verify)(self)
    }
}

/// Declares the incidents that an engine finds in the rows of its captures: the type that is saved, with one line for each
/// kind. A line names the type with the declaration, which holds what the case keeps. `Variant as Type` is a kind that
/// keeps nothing.
#[macro_export]
macro_rules! own_incidents {
    (
        $(#[$attribute:meta])*
        pub enum $name:ident in $family:ty, explained by $verdict:ty, dated by $row:ty {
            $(
                $(#[$said:meta])*
                $variant:ident
                $(($case:ty))?
                $({ $field:ident: Box<$boxed:ty> })?
                $(as $empty:path)?
            ),+ $(,)?
        }
    ) => {
        $(#[$attribute])*
        pub enum $name {
            $($(#[$said])* $variant $((#[ts(as = "::culprit_check_kit::declared_incident::Inlined<_>")] $case))? $({ $field: Box<$boxed> })?),+
        }

        impl $name {
            /// What opens a case of each kind, and what the collector asks about it.
            pub const CASES: &'static [::culprit_protocol::recipes::OwnCase] = &[
                $((
                    stringify!($variant),
                    <$($case)? $($boxed)? $($empty)? as $crate::declared_incident::DeclaredCase>::KIND.reads(),
                )),+
            ];

            /// The name of its kind, and the case.
            fn known(&self) -> (&'static str, &dyn $crate::declared_incident::KnownCase<Incident = Self>) {
                match self {
                    $(
                        Self::$variant $(($crate::own_incidents!(@bind case $case)))? $({ $field: case })? => (
                            stringify!($variant),
                            $($crate::own_incidents!(@bind case $case))?
                            $({ let $field = case; &**$field })?
                            $(&$empty)?
                        )
                    ),+
                }
            }
        }

        impl ::culprit_protocol::own_incidents::OwnIncident for $name {
            type Family = $family;
            type Verdict = $verdict;
            type DatedRow = $row;

            fn family(&self) -> $family {
                self.known().1.family()
            }

            fn explained_by(&self, verdict: &$verdict) -> Option<::culprit_protocol::own_incidents::IncidentDetail> {
                self.known().1.explained_by(verdict)
            }

            fn moment(&self, row: Option<&$row>) -> Option<::culprit_protocol::diagnostic_revision::Moment> {
                self.known().1.moment(row)
            }
        }

        impl $crate::incident_limit::LimitedIncident for $name {
            fn incident_limit(&self) -> $crate::incident_limit::IncidentLimit {
                self.known().1.limit()
            }

            fn incident_extent(&self) -> $crate::incident_limit::Extent {
                self.known().1.extent()
            }
        }

        impl ::culprit_protocol::diagnostic_revision::NativeIncident for $name {
            fn is_valid(&self) -> bool {
                self.known().1.is_valid()
            }

            fn accepts_identity(&self, identity: &::culprit_protocol::NativeRecordIdentity) -> bool {
                self.known().1.accepts_identity(identity)
            }

            fn can_open_from(&self, identity: &::culprit_protocol::NativeRecordIdentity) -> bool {
                self.known().1.can_open_from(identity)
            }

            fn recovery_policy(&self) -> ::culprit_protocol::diagnostic_revision::IncidentRecovery {
                self.known().1.over()
            }

            fn trouble_of(&self) -> ::culprit_protocol::diagnostic_revision::TroubleOf {
                self.known().1.trouble_of()
            }

            fn happens_to(&self) -> Option<Vec<&str>> {
                self.known().1.happens_to()
            }

            fn group_namespace(&self) -> Option<&'static str> {
                self.known().1.group_namespace()
            }

            fn whole_at(&self) -> Option<u32> {
                self.known().1.whole_at()
            }

            fn unlisted(&self) -> Vec<::culprit_model::i18n::Message> {
                self.known().1.unlisted()
            }

            fn statement(&self) -> Option<&::culprit_model::NativeQueryIdentity> {
                self.known().1.statement()
            }

            fn title(&self) -> ::culprit_model::i18n::Message {
                self.known().1.title()
            }

            fn responsible(&self) -> ::culprit_protocol::derived_diagnosis::responsibility::Responsibility {
                self.known().1.responsible()
            }

            fn names(&self) -> Vec<::culprit_protocol::derived_diagnosis::responsibility::Named> {
                self.known().1.names()
            }

            fn trigger(&self) -> ::culprit_protocol::recipes::Trigger {
                let (name, case) = self.known();
                ::culprit_protocol::recipes::Trigger::Own((name, case.asks()))
            }

            fn guidance(&self) -> ::culprit_model::i18n::Message {
                self.known().1.next_step()
            }

            fn verification(&self) -> ::culprit_model::i18n::Message {
                self.known().1.verify()
            }

            fn recorded_details(&self) -> Vec<::culprit_model::i18n::Message> {
                self.known().1.recorded_details()
            }
        }
    };
    // A name for the one field of a variant, which only the pattern of a variant with a field may have.
    (@bind $name:ident $case:ty) => { $name };
}

#[cfg(test)]
mod tests;
