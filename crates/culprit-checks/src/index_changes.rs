//! What somebody has to know right before they change an index: an operation that has to end first, or a build that the
//! list of indexes doesn't show. The findings and the index advisor both take it from here.
use crate::refine::MAX_REFINE_SQL_BYTES;
use culprit_model::{
    AdvicePart, GrammarProfile, IndexState, IndexStep, Profile, ServerInfo, ServerPolicyInput, SuggestedSql,
    catalog::{IndexStat, TableStat},
    i18n::Message,
    refinement::BeforeFix,
    sql::creates_index_for_grammar,
};

/// The change that a piece of advice asks for.
pub(crate) enum IndexChange<'i> {
    New,
    /// One gets more columns, or serves queries again.
    Rebuilt,
    /// These are dropped or turned off.
    Existing(Vec<&'i IndexStat>),
}

impl IndexChange<'_> {
    /// What advice to add an index does. It can also change one that is there. The index of a partitioned table, though,
    /// is completed with new ones on its partitions.
    pub(crate) fn by_adding(sql: &SuggestedSql, grammar: &GrammarProfile) -> Self {
        if creates_index(sql, grammar) { Self::New } else { Self::Rebuilt }
    }
}

/// The statement of a plan hint reaches a finding without a word about what it changes.
pub(crate) fn creates_index(sql: &SuggestedSql, grammar: &GrammarProfile) -> bool {
    match sql {
        SuggestedSql::Statement { text, .. } => {
            text.len() <= MAX_REFINE_SQL_BYTES && creates_index_for_grammar(text, grammar)
        }
        SuggestedSql::Advice(advice) => {
            // A name or a value can look like a word of the statement, so it isn't read.
            let words = advice.parts().iter().map(|part| match part {
                AdvicePart::Product { text } => text.as_str(),
                _ => " x ",
            });
            creates_index_for_grammar(&words.collect::<String>(), grammar)
        }
    }
}

pub(crate) struct IndexChanges<'a> {
    profile: &'a Profile,
    server: ServerPolicyInput<'a>,
    read_at: &'a str,
}

impl<'a> IndexChanges<'a> {
    pub(crate) fn observe(profile: &'a Profile, server: &'a ServerInfo, read_at: &'a str) -> Option<Self> {
        Some(Self { profile, server: profile.server_policy(server).ok()?, read_at })
    }

    /// One sentence at most. An operation that hasn't ended comes first, because the change fails until it has.
    pub(crate) fn before(&self, change: &IndexChange<'_>, table: Option<&TableStat>) -> Option<(BeforeFix, Message)> {
        let unfinished = table.and_then(|table| {
            let unfinished = table.unfinished_index_operation.as_ref()?;
            let step = IndexStep::Change { schema: &table.schema, table: &table.name, unfinished };
            self.ask(BeforeFix::EndIndexOperation, step)
        });
        unfinished.or_else(|| match change {
            IndexChange::New => self.ask(BeforeFix::LookForBuild, IndexStep::Create),
            IndexChange::Rebuilt => self.ask(BeforeFix::LookForBuild, IndexStep::Rebuild),
            IndexChange::Existing(indexes) => {
                let invalid = indexes.iter().filter(|index| index.state == Some(IndexState::Invalid));
                let indexes: Vec<_> = invalid.map(|index| index.name.clone()).collect();
                let step = IndexStep::DropInvalid { indexes: &indexes, read_at: self.read_at };
                if indexes.is_empty() { None } else { self.ask(BeforeFix::LookForBuild, step) }
            }
        })
    }

    fn ask(&self, first: BeforeFix, step: IndexStep<'_>) -> Option<(BeforeFix, Message)> {
        Some((first, self.profile.before_an_index_change(self.server, step)?))
    }

    /// The same beside the reason of a piece of advice, for readers who get no steps.
    pub(crate) fn beside(&self, reason: String, change: &IndexChange<'_>, table: Option<&TableStat>) -> String {
        match self.before(change, table) {
            Some((BeforeFix::EndIndexOperation, first)) => [first.render(), reason].join(" "),
            Some((BeforeFix::LookForBuild, look)) => [reason, look.render()].join(" "),
            None => reason,
        }
    }
}
