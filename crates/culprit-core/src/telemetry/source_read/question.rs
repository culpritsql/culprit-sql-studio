//! A source question is an admitted read, not evidence that the read took place.
//! Native catalogs own the selector, execution authority and prompt for each question.
use super::{CollectionDescription, Deserialize, Result, Serialize, SourceReadPrerequisite, TS};
use crate::telemetry::{NativeDataset, RecipeSelector, SnapshotDataset, TelemetryCollection};
use culprit_model::i18n::Message;
use culprit_protocol::source_read::{QuestionDefinition, ReadQuestion, SnapshotRows};

culprit_knowledge_roster::engine_questions! {
    #[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
    #[serde(rename_all = "kebab-case")]
    #[ts(export)]
    #[derive(culprit_model::EngineOwners)]
    #[engine_owners(owner = Self::owner)]
    pub enum SourceReadQuestion on NativeDataset {
        ReadableSecondaryRecovery = QuestionDefinition::secondary_recovery(),
    }
}

impl ReadQuestion for SourceReadQuestion {
    type Dataset = SnapshotDataset;
    type SharedAuthority = culprit_mssql::source_read::SharedResourceReadScope;

    fn contract(self) -> QuestionDefinition<SnapshotDataset> {
        self.definition()
    }

    fn admit_before(self) -> Option<Self> {
        self.asked_first()
    }

    fn admission_owner(&self) -> Option<culprit_model::EngineId> {
        self.owner()
    }
}

impl SourceReadQuestion {
    pub fn dataset(self) -> Option<SnapshotDataset> {
        self.definition().dataset()
    }

    pub fn collection(self) -> TelemetryCollection {
        self.definition().collection()
    }

    pub fn selector(self) -> RecipeSelector {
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
    pub(crate) fn append_history_prerequisite(&self, proof: &SourceReadPrerequisite, reasons: &mut Vec<Message>) {
        match (self, proof) {
            (Self::Mssql(_), SourceReadPrerequisite::Mssql(proof)) => proof.append_history(reasons),
            (Self::Postgres(_), SourceReadPrerequisite::Postgres(proof)) => proof.append_history(reasons),
            _ => {}
        }
    }
}
