//! A source question is an admitted read, not evidence that the read took place.
//! Native catalogs own the selector, execution authority and prompt for each question.
use super::{CollectionDescription, Deserialize, NativeReadContext, Result, Serialize, SourceReadPrerequisite, TS};
use crate::telemetry::NativeDataset;
use crate::telemetry::{RecipeSelector, SnapshotDataset, TelemetryCollection};
use culprit_model::i18n::Message;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mysql_knowledge::source_question::MysqlQuestion;
use culprit_postgres_portable::capture::PostgresQuestion;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadAuthority {
    Logical,
    Local,
    LocalOrShared,
    ReadableSecondary,
}

pub(super) struct QuestionDefinition {
    pub(super) order: usize,
    pub(super) authority: ReadAuthority,
    pub(super) dataset: Option<SnapshotDataset>,
    pub(super) source: Option<&'static str>,
    pub(super) needs_live_episode: bool,
    pub(super) prompt: Option<fn() -> Message>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum SourceReadQuestion {
    ReadableSecondaryRecovery,
    Mssql(MssqlQuestion),
    Postgres(PostgresQuestion),
    Mysql(MysqlQuestion),
}
impl culprit_protocol::source_read::ReadQuestion for SourceReadQuestion {
    fn requires_live_episode(self) -> bool {
        self.definition().needs_live_episode
    }
}

impl SourceReadQuestion {
    pub(crate) fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::Mssql(_) => Some(crate::engines::admission_ids::MSSQL),
            Self::Mysql(_) => Some(crate::engines::admission_ids::MYSQL),
            Self::Postgres(_) => Some(crate::engines::admission_ids::POSTGRES),
            Self::ReadableSecondaryRecovery => None,
        }
    }

    const fn definition(self) -> QuestionDefinition {
        match self {
            Self::ReadableSecondaryRecovery => QuestionDefinition {
                order: 4,
                authority: ReadAuthority::ReadableSecondary,
                dataset: Some(SnapshotDataset::ReadableSecondaryRecovery),
                source: None,
                needs_live_episode: true,
                prompt: Some(|| culprit_model::message!("view.secondary_recovery.question")),
            },
            Self::Mssql(question) => {
                use culprit_mssql::source_read::{Authority, QuestionDataset};
                let declared = culprit_mssql::source_read::definition(question);
                QuestionDefinition {
                    order: declared.order,
                    authority: match declared.authority {
                        Authority::Logical => ReadAuthority::Logical,
                        Authority::Local => ReadAuthority::Local,
                        Authority::LocalOrShared => ReadAuthority::LocalOrShared,
                    },
                    dataset: Some(match declared.dataset {
                        QuestionDataset::Native(dataset) => SnapshotDataset::Native(NativeDataset::Mssql(dataset)),
                        QuestionDataset::RetainedPlans => SnapshotDataset::RetainedPlans,
                    }),
                    source: declared.source,
                    needs_live_episode: declared.needs_live_episode,
                    prompt: declared.prompt,
                }
            }
            Self::Postgres(question) => QuestionDefinition {
                order: 3,
                authority: ReadAuthority::Local,
                dataset: Some(SnapshotDataset::Native(NativeDataset::Postgres(
                    culprit_postgres_knowledge::source_question::dataset(question),
                ))),
                source: None,
                needs_live_episode: true,
                prompt: Some(culprit_postgres_knowledge::source_question::prompt(question)),
            },
            Self::Mysql(question) => QuestionDefinition {
                order: question.order(),
                authority: ReadAuthority::Local,
                dataset: None,
                source: Some(question.source()),
                needs_live_episode: true,
                prompt: None,
            },
        }
    }

    pub const COUNT: usize = 1 + MssqlQuestion::ALL.len() + PostgresQuestion::ALL.len() + MysqlQuestion::ALL.len();

    pub fn all() -> impl Iterator<Item = Self> {
        std::iter::once(Self::ReadableSecondaryRecovery)
            .chain(MssqlQuestion::ALL.iter().copied().map(Self::Mssql))
            .chain(PostgresQuestion::ALL.iter().copied().map(Self::Postgres))
            .chain(MysqlQuestion::ALL.iter().copied().map(Self::Mysql))
    }

    pub(super) fn authority(self) -> ReadAuthority {
        self.definition().authority
    }

    pub(super) const fn order(self) -> usize {
        self.definition().order
    }

    pub const fn dataset(self) -> Option<SnapshotDataset> {
        self.definition().dataset
    }
    pub const fn collection(self) -> TelemetryCollection {
        match self.dataset() {
            Some(dataset) => TelemetryCollection::Snapshot(dataset),
            None => TelemetryCollection::Activity,
        }
    }
    pub const fn selector(self) -> RecipeSelector {
        match self.definition().source {
            Some(source) => RecipeSelector::source(self.collection(), source),
            None => RecipeSelector::Collection(self.collection()),
        }
    }
    pub(super) fn admit_before(self) -> Option<Self> {
        match self {
            Self::Mssql(question) => culprit_mssql::source_read::admit_before(question).map(Self::Mssql),
            _ => None,
        }
    }
    pub fn recorded_prompt(self) -> Option<Message> {
        self.definition().prompt.map(|render| render())
    }
    pub(in crate::telemetry) fn accepts_operational(
        self,
        source: &CollectionDescription,
        row: &crate::Observation,
        execution: &NativeReadContext,
    ) -> Result<bool> {
        let requires_native = match self {
            Self::Mssql(question) => culprit_mssql::source_read::requires_native_row(question),
            Self::ReadableSecondaryRecovery | Self::Postgres(_) => true,
            Self::Mysql(_) => return Ok(false),
        };
        let Some(dataset) = self.dataset() else { return Ok(false) };
        if requires_native {
            Ok(row.body.engine_fact().is_some_and(|fact| fact.fits_restricted_source_read(source, dataset, execution)))
        } else {
            super::super::unscoped_operational_row_fits(row, source)
        }
    }
    pub fn accepts_dataset(self, dataset: SnapshotDataset) -> bool {
        self.dataset() == Some(dataset)
    }
    pub(in crate::telemetry) fn reserves_source(collection: TelemetryCollection, source: &str) -> bool {
        Self::all().any(|question| question.collection() == collection && question.definition().source == Some(source))
    }
}

impl SourceReadQuestion {
    pub(crate) fn history_reuse(self) -> Option<(Message, [Message; 2])> {
        match self {
            Self::Mssql(question) => culprit_mssql::source_read::history_reuse(question),
            _ => None,
        }
    }

    pub(crate) fn append_history_prerequisite(&self, proof: &SourceReadPrerequisite, reasons: &mut Vec<Message>) {
        match (self, proof) {
            (Self::Mssql(_), SourceReadPrerequisite::Mssql(proof)) => proof.append_history(reasons),
            (Self::Postgres(_), SourceReadPrerequisite::Postgres(proof)) => proof.append_history(reasons),
            _ => {}
        }
    }
}
