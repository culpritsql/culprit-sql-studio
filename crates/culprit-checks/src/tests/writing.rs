//! An engine whose dialect writes statements: one that creates an index, one that drops it, and one that ends a session.
use culprit_check_kit::test_support::profile::{PROFILE, base_grammar};
use culprit_model::{
    AdviceIdentifierQuote, AdviceSql, AdviceSyntax, Dialect, GrammarProfile, NewIndexSpec, OnlineIndexDdlKind, Profile,
    declare_advice_fragments,
    dialect::EmptyIdentifier,
    i18n::CatalogKey,
    profile::{CatalogProfile, PlanProfile},
    t,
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
        END_SESSION => "END\nSESSION ",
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

/// Writes all three, and builds an index in this way beside other work.
struct Writing(OnlineIndexDdlKind);

impl Dialect for Writing {
    fn quote(&self, ident: &str) -> Result<String, EmptyIdentifier> {
        GRAMMAR.quote_strict(ident)
    }
    fn online_index_ddl(&self) -> OnlineIndexDdlKind {
        self.0
    }
    fn create_index_advice(&self, index: &NewIndexSpec<'_>) -> Option<AdviceSql> {
        let mut sql = AdviceSql::builder();
        sql.fragment(CREATE_INDEX).identifier(index.name, QUOTE).fragment(ON);
        sql.relation(index.target, &SYNTAX, QUOTE).fragment(SPACE_OPEN_PAREN);
        sql.index_keys(index.keys, false, &SYNTAX, QUOTE).fragment(CLOSE_PAREN).fragment(SEMICOLON);
        Some(sql.build())
    }
    fn drop_index_advice(&self, schema: &str, _: &str, index: &str) -> Option<AdviceSql> {
        let mut sql = AdviceSql::builder();
        sql.fragment(DROP_INDEX).identifier(schema, QUOTE).fragment(DOT);
        sql.identifier(index, QUOTE).fragment(SEMICOLON);
        Some(sql.build())
    }
    fn end_session_advice(&self, session: &str) -> Option<AdviceSql> {
        let mut sql = AdviceSql::builder();
        sql.fragment(END_SESSION).identifier(session, AdviceIdentifierQuote::UnquotedDigits).fragment(SEMICOLON);
        Some(sql.build())
    }
    fn advice_fragments(&self) -> culprit_model::AdviceFragmentSet {
        const { culprit_model::AdviceFragmentSet::new(&[FRAGMENTS]) }
    }
    fn advice_syntax(&self) -> Option<&'static AdviceSyntax> {
        Some(&SYNTAX)
    }
}

/// A table of this kind can't lose an index while others work with it.
pub(crate) const LOCKED_BY_A_DROP: &str = "locked-by-a-drop";
pub(crate) const WARNING: CatalogKey<'static> = culprit_model::catalog_key!("common.impact.setting");

struct Locking;

impl Dialect for Locking {
    fn quote(&self, ident: &str) -> Result<String, EmptyIdentifier> {
        ORDINARY.quote(ident)
    }
    fn drop_index_advice(&self, schema: &str, table: &str, index: &str) -> Option<AdviceSql> {
        ORDINARY.drop_index_advice(schema, table, index)
    }
    fn drop_index_warning(&self) -> Option<CatalogKey<'static>> {
        Some(WARNING)
    }
    fn advice_fragments(&self) -> culprit_model::AdviceFragmentSet {
        ORDINARY.advice_fragments()
    }
    fn advice_syntax(&self) -> Option<&'static AdviceSyntax> {
        ORDINARY.advice_syntax()
    }
}

const ORDINARY: Writing = Writing(OnlineIndexDdlKind::None);

pub(crate) static WRITES_INDEXES: Profile = Profile {
    plan: &PlanProfile { dialect: &ORDINARY, table_dialects: &[(LOCKED_BY_A_DROP, &Locking)], ..*PROFILE.plan },
    // Every engine says what to do before an unread index goes.
    catalog: &CatalogProfile { unused_index_advice: |_, _| t!("check.unused_index.verify.unread"), ..*PROFILE.catalog },
    ..PROFILE
};

/// The same engine, which builds an index beside other work when it is told to.
pub(crate) static BUILDS_CONCURRENTLY: Profile =
    Profile { plan: &PlanProfile { dialect: &Writing(OnlineIndexDdlKind::Concurrently), ..*PROFILE.plan }, ..PROFILE };
