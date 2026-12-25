//! A source question is an admitted read, not evidence that the read took place.
//! Native catalogs own the selector, execution authority and prompt for each question.
use super::{CollectionDescription, Deserialize, Result, Serialize, SourceReadPrerequisite, TS};
use crate::telemetry::NativeDataset;
use crate::telemetry::{RecipeSelector, SnapshotDataset, TelemetryCollection};
use culprit_model::i18n::Message;
use culprit_mssql_portable::capture::MssqlQuestion;
use culprit_mysql_knowledge::source_question::MysqlQuestion;
use culprit_postgres_portable::capture::PostgresQuestion;
use culprit_protocol::source_read::{QuestionDefinition, ReadQuestion, SnapshotRows};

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
impl ReadQuestion for SourceReadQuestion {
    type Dataset = SnapshotDataset;
    type SharedAuthority = culprit_mssql::source_read::SharedResourceReadScope;

    fn contract(self) -> QuestionDefinition<SnapshotDataset> {
        self.definition()
    }

    fn admit_before(self) -> Option<Self> {
        match self {
            Self::Mssql(question) => culprit_mssql::source_read::admit_before(question).map(Self::Mssql),
            _ => None,
        }
    }

    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        match self {
            Self::Mssql(_) => Some(crate::engines::admission_ids::MSSQL),
            Self::Mysql(_) => Some(crate::engines::admission_ids::MYSQL),
            Self::Postgres(_) => Some(crate::engines::admission_ids::POSTGRES),
            Self::ReadableSecondaryRecovery => None,
        }
    }
}

impl SourceReadQuestion {
    pub(super) const fn definition(self) -> QuestionDefinition<SnapshotDataset> {
        match self {
            Self::ReadableSecondaryRecovery => QuestionDefinition::secondary_recovery(),
            Self::Mssql(question) => {
                use culprit_mssql::source_read::QuestionDataset;
                let declared = culprit_mssql::source_read::definition(question);
                QuestionDefinition::Snapshot(declared.bind(match declared.dataset {
                    QuestionDataset::Native(dataset) => SnapshotDataset::Native(NativeDataset::Mssql(dataset)),
                    QuestionDataset::RetainedPlans => SnapshotDataset::RetainedPlans,
                }))
            }
            Self::Postgres(question) => {
                let declared = culprit_postgres_knowledge::source_question::definition(question);
                QuestionDefinition::Snapshot(
                    declared.bind(SnapshotDataset::Native(NativeDataset::Postgres(declared.dataset))),
                )
            }
            Self::Mysql(question) => QuestionDefinition::Activity(question.policy()),
        }
    }

    pub const COUNT: usize = 1 + MssqlQuestion::ALL.len() + PostgresQuestion::ALL.len() + MysqlQuestion::ALL.len();

    pub fn all() -> impl Iterator<Item = Self> {
        std::iter::once(Self::ReadableSecondaryRecovery)
            .chain(MssqlQuestion::ALL.iter().copied().map(Self::Mssql))
            .chain(PostgresQuestion::ALL.iter().copied().map(Self::Postgres))
            .chain(MysqlQuestion::ALL.iter().copied().map(Self::Mysql))
    }

    pub const fn dataset(self) -> Option<SnapshotDataset> {
        self.definition().dataset()
    }

    pub const fn collection(self) -> TelemetryCollection {
        self.definition().collection()
    }

    pub const fn selector(self) -> RecipeSelector {
        let declared = self.definition();
        match declared.policy().source.selector() {
            Some(source) => RecipeSelector::source(declared.collection(), source),
            None => RecipeSelector::Collection(declared.collection()),
        }
    }

    pub fn recorded_prompt(self) -> Option<Message> {
        self.policy().prompt.map(|render| render())
    }

    /// What the login needs before the source answers.
    pub fn missing_right(self) -> Option<Message> {
        self.policy().missing_right.map(|render| render())
    }
    pub(in crate::telemetry) fn accepts_operational(
        self,
        source: &CollectionDescription,
        row: &crate::Observation,
        rules: &dyn crate::telemetry::RowRules,
    ) -> Result<bool> {
        let QuestionDefinition::Snapshot(question) = self.definition() else { return Ok(false) };
        match question.rows {
            // Two engines ask this question, and it has one rule.
            SnapshotRows::Restricted if self == Self::ReadableSecondaryRecovery => {
                Ok(row.body.engine_fact().is_some_and(|fact| fact.recovery_reader(source).is_some()))
            }
            SnapshotRows::Restricted => rules.answer_holds(self, source, row),
            SnapshotRows::Unscoped => super::super::unscoped_operational_row_fits(row, source, rules),
        }
    }
    pub(in crate::telemetry) fn reserves_source(collection: TelemetryCollection, source: &str) -> bool {
        Self::all()
            .any(|question| question.collection() == collection && question.policy().source.selector() == Some(source))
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
