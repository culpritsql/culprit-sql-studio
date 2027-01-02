//! Which checks a saved capture is for.
//!
//! A capture is judged together with the tables, indexes and settings that were saved last. They explain what the checks
//! find. A check that is only about them has nothing new to say, so it waits for the capture that brings them.

use crate::evidence::requirements::{
    EvidencePolicy, OwnAnswer, PostureMeasure, QueryMeasure, Requirement, TableMeasure,
};
use culprit_model::{EngineOwners, SourceId, coverage::same_source, coverage::sources};

/// What is saved beside other captures.
const COMPANIONS: &[&str] = &[
    sources::CATALOG,
    sources::TABLES,
    sources::INDEXES,
    sources::COLUMNS,
    sources::FOREIGN_KEYS,
    sources::CHECK_CONSTRAINTS,
    sources::CONSTRAINTS,
    sources::TRIGGERS,
    sources::PARTITIONS,
    sources::STATISTICS,
    sources::TABLE_STORAGE,
    sources::SIZES,
    sources::SETTINGS,
];

fn is_a_companion(source: &str) -> bool {
    COMPANIONS.iter().any(|name| same_source(name, source))
}

/// The sources that a saved capture brought itself, also those that it couldn't read.
#[derive(Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Captured {
    sources: Vec<SourceId>,
    measured: bool,
    /// The questions for which it brought a source that only this engine has.
    answers: Vec<OwnAnswer>,
}

impl Captured {
    /// `kind` are the sources that every capture of this kind has. What a capture of tables or settings names beside them
    /// is a part of the same, such as one group of the settings, and no measurement. `policy` names the sources that only
    /// this engine has for some of the questions.
    pub fn new(kind: &[&'static str], named: impl IntoIterator<Item = SourceId>, policy: &EvidencePolicy) -> Self {
        let sources: Vec<_> = kind.iter().map(|name| SourceId::from_static(name)).chain(named).collect();
        let of_companions = !kind.is_empty() && kind.iter().all(|name| is_a_companion(name));
        let measured = !of_companions && sources.iter().any(|source| !is_a_companion(source));
        let brought = |name: &str| sources.iter().any(|source| same_source(name, source));
        let answers = policy.own_answers.iter().filter(|(_, name)| brought(name)).map(|(question, _)| *question);
        let answers = answers.collect();
        Self { sources, measured, answers }
    }

    /// Whether a check with these requirements is about this capture. What only a companion can bring counts for a
    /// check that asks for nothing else.
    pub fn is_for(&self, requirements: &[Requirement<'_>]) -> bool {
        let (companions, own): (Vec<_>, Vec<_>) =
            requirements.iter().filter_map(|requirement| self.brings(requirement)).partition(|one| one.a_companion);
        let deciding = if own.is_empty() { companions } else { own };
        deciding.iter().any(|one| one.brought)
    }

    /// `None` for a requirement that no source can meet.
    fn brings(&self, requirement: &Requirement<'_>) -> Option<Brought> {
        let named =
            |names: &[&str]| self.sources.iter().any(|source| names.iter().any(|name| same_source(name, source)));
        let companion = |names: &[&str]| Some(Brought { a_companion: true, brought: named(names) });
        let own = |brought| Some(Brought { a_companion: false, brought });
        match requirement {
            Requirement::IndexCatalog => companion(&[sources::INDEXES, sources::TABLES, sources::CATALOG]),
            Requirement::ForeignKeys => companion(&[sources::FOREIGN_KEYS, sources::CATALOG]),
            // The indexes that came beside a capture were judged with their own one.
            Requirement::IndexHistory | Requirement::UnreadIndexes | Requirement::UnreadIndexSizes => {
                own(named(&[sources::INDEXES, sources::CATALOG]))
            }
            Requirement::Tables(TableMeasure::Writes) if named(&[sources::TABLE_WRITES]) => {
                Some(Brought { a_companion: true, brought: true })
            }
            Requirement::Tables(_) | Requirement::TimeOfFullReads => {
                companion(&[sources::TABLES, sources::TABLE_STORAGE, sources::PARTITIONS, sources::CATALOG])
            }
            Requirement::Statistics => companion(&[sources::STATISTICS, sources::TABLES]),
            Requirement::Settings | Requirement::ConfigurationApplicability => companion(&[sources::SETTINGS]),
            Requirement::SettingsGroup(group) => companion(&[group, sources::SETTINGS]),
            Requirement::Source(name) if is_a_companion(name) => companion(&[name]),
            Requirement::Source(name) => own(named(&[name])),
            Requirement::Observed(_, names) | Requirement::Additional(names) if !names.is_empty() => own(named(names)),
            Requirement::Separate(questions) => {
                own(questions.iter().any(|question| self.is_for(std::slice::from_ref(question))))
            }
            Requirement::Query(QueryMeasure::FamiliesOrPlanCache) => {
                own(self.answers.contains(&OwnAnswer::PlanCache) || named(&[sources::WORKLOAD]))
            }
            Requirement::Query(_) => own(named(&[sources::WORKLOAD])),
            Requirement::Deadlocks => own(named(&[sources::DEADLOCKS])),
            Requirement::Pressure { timed_files: true, .. } => own(named(&[sources::FILE_LATENCY])),
            Requirement::Posture(PostureMeasure::Auditing) => own(named(&[
                culprit_model::posture::POSTURE_SOURCE,
                culprit_model::posture::AUDIT_TRAIL_SOURCE,
            ])),
            Requirement::Posture(measure) => {
                let own_list = self.answers.contains(&OwnAnswer::Posture(*measure));
                own(own_list || named(&[culprit_model::posture::POSTURE_SOURCE]))
            }
            Requirement::Observed(..)
            | Requirement::Additional(_)
            | Requirement::CurrentDatabaseQueue(_)
            | Requirement::WholeServer(_)
            | Requirement::RoomForRequests
            | Requirement::Pressure { .. }
            | Requirement::Replicas
            | Requirement::RepeatedWaits
            | Requirement::SampledHours
            // The capture's kind says more than a name here, because several sources can supply it.
            | Requirement::TimeAtLimits => own(self.measured),
            Requirement::Unknown | Requirement::Incomplete(_) => None,
        }
    }
}

struct Brought {
    a_companion: bool,
    brought: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::requirements::Observation;

    fn is_for(brought: &[&'static str], requirements: &[Requirement<'_>]) -> bool {
        Captured::new(&[], brought.iter().map(|name| SourceId::from_static(name)), &EvidencePolicy::default())
            .is_for(requirements)
    }

    #[test]
    fn the_parts_of_a_settings_capture_are_no_measurement() {
        let parts = || ["one group of settings", "another"].map(SourceId::from_static);
        let any_measurement =
            [Requirement::Replicas, Requirement::TimeAtLimits, Requirement::Observed(Observation::RequestCounts, &[])];
        for requirement in any_measurement {
            for (kind, expected) in
                [(&[sources::SETTINGS][..], false), (&[sources::SEQUENCE_CAPACITY], true), (&[], true)]
            {
                let captured = Captured::new(kind, parts(), &EvidencePolicy::default());
                assert_eq!(captured.is_for(&[requirement]), expected, "{kind:?} {requirement:?}");
            }
        }
        let settings = Captured::new(&[sources::SETTINGS], parts(), &EvidencePolicy::default());
        assert!(settings.is_for(&[Requirement::Settings]) && settings.is_for(&[Requirement::SettingsGroup("another")]));
        assert!(settings.is_for(&[Requirement::Source("another")]), "a check can still ask for a part");
    }

    #[test]
    fn a_check_about_tables_waits_for_the_capture_that_brings_them() {
        let unused = [Requirement::IndexCatalog, Requirement::UnreadIndexes, Requirement::UnreadIndexSizes];
        let constraint = [Requirement::Source(sources::CONSTRAINTS)];
        let setting = [Requirement::Settings, Requirement::ConfigurationApplicability];
        for other in [sources::DEADLOCKS, sources::WORKLOAD, "a poll"] {
            for requirements in [&unused[..], &constraint, &setting] {
                assert!(!is_for(&[other], requirements), "{other} {requirements:?}");
            }
        }
        assert!(is_for(&[sources::INDEXES], &unused) && !is_for(&[sources::TABLES], &unused));
        assert!(is_for(&[sources::TABLES], &unused[..1]), "what tables and indexes bring together");
        assert!(!is_for(&[sources::INDEXES], &constraint) && is_for(&[sources::CONSTRAINTS], &constraint));
        assert!(is_for(&[sources::SETTINGS], &setting) && !is_for(&[sources::TABLES], &setting));
        assert!(is_for(&["table_storage"], &[Requirement::Tables(TableMeasure::Bloat)]), "however the name is written");
        let written =
            |measure| is_for(&[sources::TABLE_WRITES], &[Requirement::IndexCatalog, Requirement::Tables(measure)]);
        assert!(written(TableMeasure::Writes) && !written(TableMeasure::Bloat), "only the writes were counted apart");
    }

    #[test]
    fn a_check_that_also_needs_a_table_waits_for_its_own_reading() {
        let hot = [Requirement::IndexCatalog, Requirement::Source("index waits")];
        assert!(is_for(&["index waits"], &hot));
        assert!(!is_for(&[sources::INDEXES, sources::TABLES], &hot) && !is_for(&["another"], &hot));

        let filtered = [Requirement::IndexCatalog, Requirement::Query(QueryMeasure::FilteredScans)];
        assert!(is_for(&[sources::WORKLOAD], &filtered) && !is_for(&[sources::INDEXES], &filtered));

        let queue = [Requirement::CurrentDatabaseQueue("waiting")];
        assert!(is_for(&["a poll"], &queue) && !is_for(&[sources::TABLES], &queue), "a poll can bring any queue");

        // A gap that is always there decides nothing.
        let grants = [Requirement::Source("grants"), Requirement::Incomplete("evidence.incomplete_coverage")];
        assert!(is_for(&["grants"], &grants) && !is_for(&["another"], &grants));
    }

    #[test]
    fn the_totals_of_the_plan_cache_bring_the_check_that_judges_them_and_no_other() {
        let families = [Requirement::Query(QueryMeasure::FamiliesOrPlanCache)];
        let statements = [Requirement::Query(QueryMeasure::FilteredScans)];
        let captured = |own_answers| {
            let policy = EvidencePolicy { own_answers, ..Default::default() };
            Captured::new(&[], [SourceId::from_static("cache totals")], &policy)
        };
        let of_cache = captured(&[(OwnAnswer::PlanCache, "cache totals")]);
        assert!(of_cache.is_for(&families) && !of_cache.is_for(&statements));
        assert!(!captured(&[(OwnAnswer::PlanCache, "another")]).is_for(&families) && !captured(&[]).is_for(&families));
        assert!(is_for(&[sources::WORKLOAD], &families), "the statements bring it too");
    }

    /// Otherwise a list that couldn't answer it would be silent about it.
    #[test]
    fn an_engines_own_list_brings_the_question_that_it_was_read_for_and_no_other() {
        let own_answers = &[(OwnAnswer::Posture(PostureMeasure::BackupRetention), "backups")];
        let policy = EvidencePolicy { own_answers, ..Default::default() };
        let brings = |source, measure| {
            Captured::new(&[], [SourceId::from_static(source)], &policy).is_for(&[Requirement::Posture(measure)])
        };
        assert!(brings("backups", PostureMeasure::BackupRetention));
        assert!(!brings("backups", PostureMeasure::IntegrityCheck) && !brings("backups", PostureMeasure::Auditing));
        assert!(!brings("another list", PostureMeasure::BackupRetention));
        assert!(brings(culprit_model::posture::POSTURE_SOURCE, PostureMeasure::BackupRetention));
    }

    #[test]
    fn a_check_with_separate_questions_goes_with_each_capture_that_answers_one() {
        let capacity = [Requirement::Separate(&[
            Requirement::Observed(Observation::Sequences, &[sources::SEQUENCE_CAPACITY]),
            Requirement::IndexCatalog,
            Requirement::Tables(TableMeasure::Capacity),
        ])];
        for (brought, expected) in [
            (sources::SEQUENCE_CAPACITY, true),
            (sources::TABLES, true),
            (sources::PARTITIONS, true),
            (sources::DEADLOCKS, false),
            (sources::SETTINGS, false),
        ] {
            assert_eq!(is_for(&[brought], &capacity), expected, "{brought}");
        }
    }
}
