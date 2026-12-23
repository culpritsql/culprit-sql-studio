//! An engine whose dialect writes the statement that creates an index and the one that drops it.
use culprit_check_kit::test_support::profile::{PROFILE, base_grammar};
use culprit_model::{
    AdviceIdentifierQuote, AdviceSql, AdviceSyntax, Dialect, GrammarProfile, NewIndexSpec, OnlineIndexDdlKind, Profile,
    declare_advice_fragments, dialect::EmptyIdentifier, profile::PlanProfile,
};

declare_advice_fragments! {
    const FRAGMENTS: &[AdviceFragment] = {
        DOT => ".",
        SPACE => " ",
        COMMA_SPACE => ", ",
        SEMICOLON => ";",
        NEWLINE => "\n",
        SINGLE_QUOTE => "'",
        OPEN_PAREN => "(",
        SPACE_OPEN_PAREN => " (",
        CLOSE_PAREN => ")",
        DESC => " DESC",
        CREATE_INDEX => "CREATE INDEX ",
        ON => " ON ",
        DROP_INDEX => "DROP INDEX ",
    };
}

static SYNTAX: AdviceSyntax = AdviceSyntax {
    dot: DOT,
    space: SPACE,
    comma_space: COMMA_SPACE,
    semicolon: SEMICOLON,
    newline: NEWLINE,
    single_quote: SINGLE_QUOTE,
    open_paren: OPEN_PAREN,
    space_open_paren: SPACE_OPEN_PAREN,
    close_paren: CLOSE_PAREN,
    asc: None,
    desc: DESC,
    include_open: None,
    validate_constraint: None,
    rollback_prepared: None,
    end_session_note: None,
    deadlock_write_lock_hint: None,
    deadlock_rcsi: None,
    ddl: None,
};
static GRAMMAR: GrammarProfile = base_grammar();
const QUOTE: AdviceIdentifierQuote = AdviceIdentifierQuote::Strict;

/// Writes both statements, and builds an index in this way beside other work.
struct Writing(OnlineIndexDdlKind);

impl Dialect for Writing {
    fn quote(&self, ident: &str) -> Result<String, EmptyIdentifier> {
        GRAMMAR.quote_strict(ident)
    }
    fn drop_index(&self, schema: &str, _: &str, index: &str) -> String {
        format!("DROP INDEX {schema}.{index};")
    }
    fn refresh_statistics(&self, _: &str) -> Option<String> {
        None
    }
    fn end_session(&self, _: &str) -> Option<String> {
        None
    }
    fn online_index_ddl(&self) -> OnlineIndexDdlKind {
        self.0
    }
    fn create_index_advice(&self, index: &NewIndexSpec<'_>) -> Option<AdviceSql> {
        let mut sql = AdviceSql::builder();
        sql.fragment(CREATE_INDEX).schema_object(index.name, QUOTE).fragment(ON);
        sql.relation(index.target, &SYNTAX, &GRAMMAR, 2, QUOTE).fragment(SPACE_OPEN_PAREN);
        sql.index_keys(index.keys, false, &SYNTAX, QUOTE).fragment(CLOSE_PAREN).fragment(SEMICOLON);
        Some(sql.build())
    }
    fn drop_index_advice(&self, schema: &str, _: &str, index: &str) -> Option<AdviceSql> {
        let mut sql = AdviceSql::builder();
        sql.fragment(DROP_INDEX).schema_object(schema, QUOTE).fragment(DOT);
        sql.schema_object(index, QUOTE).fragment(SEMICOLON);
        Some(sql.build())
    }
    fn advice_fragments(&self) -> culprit_model::AdviceFragmentSet {
        const { culprit_model::AdviceFragmentSet::new(&[FRAGMENTS]) }
    }
    fn advice_syntax(&self) -> Option<&'static AdviceSyntax> {
        Some(&SYNTAX)
    }
}

pub(crate) static WRITES_INDEXES: Profile =
    Profile { plan: &PlanProfile { dialect: &Writing(OnlineIndexDdlKind::None), ..*PROFILE.plan }, ..PROFILE };

/// The same engine, which builds an index beside other work when it is told to.
pub(crate) static BUILDS_CONCURRENTLY: Profile =
    Profile { plan: &PlanProfile { dialect: &Writing(OnlineIndexDdlKind::Concurrently), ..*PROFILE.plan }, ..PROFILE };
