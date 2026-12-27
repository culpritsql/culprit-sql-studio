//! SQL Server decisions for index changes, over already-qualified catalog and recommendation rows.

use culprit_check_kit::index_remedy::{ExistingIndexAdvice, ExistingIndexChange};
use culprit_model::{EngineRefusal, Fix, ResolvedServer, SqlIdent, format, t};

use culprit_model::{AdviceFragment, AdviceIdentifierQuote::Engine, AdviceSql, AdviceSqlBuilder, SuggestedSql};
use culprit_mssql_portable::{ID, PROFILE, advice_fragments as sql, index_builds};

pub fn modify_existing_index(change: &ExistingIndexChange<'_>) -> ExistingIndexAdvice {
    if change.index.is_unfinished() {
        let found = t!("common.bring_back.mssql_unseen", index = &change.index.name);
        return change.restore(None, [found, index_builds::look_for_a_build().render()].join(" "));
    }
    match mssql_widening(change) {
        Ok(advice) => advice,
        Err(_) => change.separate_index(|| t!("view.plan_advice.index.definitions_unavailable")),
    }
}

fn mssql_widening(change: &ExistingIndexChange<'_>) -> culprit_model::error::Result<ExistingIndexAdvice> {
    let index = change.index;
    let schema = SqlIdent::new(&index.schema)?;
    let table = SqlIdent::new(&index.table)?;
    let name = SqlIdent::new(&index.name)?;
    let target = IndexTarget { schema: &schema, table: &table, name: &name };
    let keys = index
        .columns
        .iter()
        .map(|key| {
            let (column, descending) = key.strip_suffix(" DESC").map_or((key.as_str(), false), |column| (column, true));
            Ok(IndexKey { column: SqlIdent::new(column)?, descending })
        })
        .collect::<culprit_model::error::Result<Vec<_>>>()?;
    let identifiers =
        |names: &[String]| names.iter().map(SqlIdent::new).collect::<culprit_model::error::Result<Vec<_>>>();
    let includes = identifiers(&index.include)?;
    let requested = identifiers(change.requested)?;
    let existing = ExistingIndex {
        target,
        keys: &keys,
        includes: &includes,
        filter: index.filter.as_deref().map_or(IndexFilter::Unfiltered, IndexFilter::CatalogPredicate),
        unique: index.is_unique,
        clustered: index.is_clustered,
        primary_key: index.is_primary_key,
        disabled: index.is_disabled,
        size_bytes: index.size_bytes,
    };
    Ok(match assess_widening(change.admitted_server(), &existing, &requested)? {
        WideningDecision::Applicable(assessment) => ExistingIndexAdvice::Applicable(assessment.word()),
        WideningDecision::Refused(refusal) => ExistingIndexAdvice::Refused(refusal.word(target, &requested)),
    })
}

#[derive(Clone, Copy)]
pub struct IndexTarget<'a> {
    pub schema: &'a SqlIdent,
    pub table: &'a SqlIdent,
    pub name: &'a SqlIdent,
}

impl IndexTarget<'_> {
    fn start(self, action: AdviceFragment, on: AdviceFragment) -> AdviceSqlBuilder {
        let mut builder = AdviceSql::builder();
        builder.fragment(action).identifier(self.name.as_str(), Engine).fragment(on).qualified_object(
            &[self.schema.as_str(), self.table.as_str()],
            &sql::ADVICE_SYNTAX,
            Engine,
        );
        builder
    }

    fn alter(self, action: AdviceFragment) -> SuggestedSql {
        let mut builder = self.start(sql::ALTER_INDEX, sql::ON_INLINE);
        builder.fragment(action);
        builder.build().into()
    }

    fn create(self, unique: bool, on: AdviceFragment) -> AdviceSqlBuilder {
        let mut builder = AdviceSql::builder();
        builder.fragment(sql::CREATE_KW);
        if unique {
            builder.fragment(sql::UNIQUE_KW);
        }
        builder.push_advice(self.start(sql::NONCLUSTERED_INDEX, on).build());
        builder
    }
}

fn column_group<'a>(
    builder: &mut AdviceSqlBuilder,
    open: AdviceFragment,
    columns: impl IntoIterator<Item = (&'a SqlIdent, bool)>,
) {
    let mut columns = columns.into_iter().peekable();
    if columns.peek().is_none() {
        return;
    }
    builder.fragment(open);
    for (index, (name, descending)) in columns.enumerate() {
        if index > 0 {
            builder.fragment(sql::COMMA_SPACE);
        }
        builder.identifier(name.as_str(), Engine);
        if descending {
            builder.fragment(sql::DESC);
        }
    }
    builder.fragment(sql::CLOSE_PAREN);
}

pub struct IndexKey {
    pub column: SqlIdent,
    pub descending: bool,
}

#[derive(Clone, Copy)]
pub enum IndexFilter<'a> {
    Unfiltered,
    /// The exact predicate from the qualified definition of this index.
    CatalogPredicate(&'a str),
    Unavailable,
}

pub struct ExistingIndex<'a> {
    pub target: IndexTarget<'a>,
    pub keys: &'a [IndexKey],
    pub includes: &'a [SqlIdent],
    pub filter: IndexFilter<'a>,
    pub unique: bool,
    pub clustered: bool,
    pub primary_key: bool,
    pub disabled: bool,
    pub size_bytes: Option<f64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WideningRefusal {
    AlreadyHeld,
    Clustered,
    PrimaryKey,
    DefinitionUnavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WideningAction<'a> {
    Restore,
    Widen { predicate: Option<&'a str> },
}

pub enum WideningDecision<'a> {
    Applicable(WideningAssessment<'a>),
    Refused(WideningRefusal),
}

pub struct WideningAssessment<'a> {
    index: &'a ExistingIndex<'a>,
    missing: Vec<&'a SqlIdent>,
    online: bool,
    action: WideningAction<'a>,
}

impl WideningAssessment<'_> {
    pub fn action(&self) -> WideningAction<'_> {
        self.action
    }

    pub fn added_columns(&self) -> impl Iterator<Item = &SqlIdent> + '_ {
        self.missing.iter().copied().filter(|_| matches!(self.action, WideningAction::Widen { .. }))
    }

    pub fn word(&self) -> Fix {
        let index = self.index;
        let name = index.target.name;
        let WideningAction::Widen { predicate } = self.action else {
            let mut summary = t!("common.bring_back.mssql", index = name.as_str());
            if !self.missing.is_empty() {
                summary.push(' ');
                summary.push_str(&t!(
                    "common.bring_back.wanted",
                    n = self.missing.len(),
                    columns = column_list(self.missing.iter().copied())
                ));
            }
            return Fix {
                summary,
                sql: Some(index.target.alter(if self.online { sql::REBUILD_ONLINE } else { sql::REBUILD })),
                cost: None,
            };
        };
        let columns = column_list(self.added_columns());
        let mut summary = vec![if index.disabled {
            t!("common.widen_index.disabled", index = name.as_str(), columns = &columns)
        } else {
            t!("common.widen_index.lookups", index = name.as_str(), columns = &columns)
        }];
        summary.push(t!("common.widen_index.keeps"));
        if index.unique {
            summary.push(t!("common.widen_index.unique", index = name.as_str()));
        }
        Fix {
            summary: summary.join(" "),
            sql: Some(self.widen_sql(predicate)),
            cost: index.size_bytes.map(|bytes| t!("common.widen_index.cost", size = format::bytes(bytes))),
        }
    }

    fn widen_sql(&self, predicate: Option<&str>) -> SuggestedSql {
        let index = self.index;
        let mut builder = index.target.create(index.unique, sql::ON_NEWLINE);
        column_group(&mut builder, sql::SPACE_OPEN_PAREN, index.keys.iter().map(|key| (&key.column, key.descending)));
        column_group(
            &mut builder,
            sql::INCLUDE_OPEN,
            index.includes.iter().chain(self.added_columns()).map(|name| (name, false)),
        );
        if let Some(predicate) = predicate {
            builder.fragment(sql::WHERE_NEWLINE).expression(predicate);
        }
        builder.fragment(if self.online { sql::REPLACE_INDEX_ONLINE } else { sql::REPLACE_INDEX });
        builder.build().into()
    }
}

impl WideningRefusal {
    pub fn word(self, target: IndexTarget<'_>, requested: &[SqlIdent]) -> String {
        let index = target.name;
        match self {
            Self::AlreadyHeld => {
                t!("common.widen_index.held", index = index.as_str(), columns = column_list(requested.iter()))
            }
            Self::Clustered => t!("common.widen_index.clustered", index = index.as_str()),
            Self::PrimaryKey => t!("common.widen_index.primary_key", index = index.as_str()),
            Self::DefinitionUnavailable => t!("view.plan_advice.index.definitions_unavailable"),
        }
    }
}

/// The caller qualifies the catalog row against this scan before passing it here. A foreign
/// server cannot authorize an action even if its identifier strings match.
pub fn assess_widening<'a>(
    server: ResolvedServer<'_>,
    index: &'a ExistingIndex<'a>,
    requested: &'a [SqlIdent],
) -> Result<WideningDecision<'a>, EngineRefusal> {
    require_owner(server)?;
    let mut missing: Vec<&SqlIdent> = Vec::new();
    for column in requested {
        let same = |other: &SqlIdent| column.as_str().eq_ignore_ascii_case(other.as_str());
        if !index.keys.iter().any(|key| same(&key.column))
            && !index.includes.iter().any(same)
            && !missing.iter().any(|other| same(other))
        {
            missing.push(column);
        }
    }
    let action = if index.disabled && (missing.is_empty() || index.clustered || index.primary_key) {
        WideningAction::Restore
    } else {
        let refusal = if missing.is_empty() {
            Some(WideningRefusal::AlreadyHeld)
        } else if index.clustered {
            Some(WideningRefusal::Clustered)
        } else if index.primary_key {
            Some(WideningRefusal::PrimaryKey)
        } else if index.keys.is_empty() {
            Some(WideningRefusal::DefinitionUnavailable)
        } else {
            None
        };
        if let Some(refusal) = refusal {
            return Ok(WideningDecision::Refused(refusal));
        }
        let predicate = match index.filter {
            IndexFilter::Unfiltered => None,
            IndexFilter::CatalogPredicate(text) if !text.trim().is_empty() => Some(text),
            _ => return Ok(WideningDecision::Refused(WideningRefusal::DefinitionUnavailable)),
        };
        WideningAction::Widen { predicate }
    };
    Ok(WideningDecision::Applicable(WideningAssessment {
        index,
        missing,
        online: !index.clustered && server.server_policy().is_ok_and(|policy| PROFILE.supports_online_rebuild(policy)),
        action,
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreateAdvice {
    IfSlow,
    Manual,
    ManualOrAutomatic,
}

/// A candidate selected against the scan's catalog and workload by the caller.
#[derive(Clone, Copy)]
pub struct RecommendedCreate<'a> {
    pub target: IndexTarget<'a>,
    pub keys: &'a [SqlIdent],
    /// The recommendation's original columns, before large-value exclusion.
    pub original_includes: &'a [SqlIdent],
    pub includes: &'a [SqlIdent],
    /// SQL from the same authenticated native recommendation. Any change to its
    /// include list requires generating the statement from the approved columns.
    pub original_script: Option<&'a str>,
    pub advice: CreateAdvice,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadMemberCoverage {
    Complete,
    Incomplete,
}

pub enum QueryStoreRequest<'a> {
    Create(RecommendedCreate<'a>),
    /// A named index matched to the current catalog. No command drops it.
    Disable {
        target: IndexTarget<'a>,
        read_members: ReadMemberCoverage,
    },
}

pub struct QueryStoreCommand<'a>(IndexCommand<'a>);

enum IndexCommand<'a> {
    Create(RecommendedCreate<'a>),
    Disable(IndexTarget<'a>),
    ReviewReadMembers,
}

pub fn assess_query_store_command<'a>(
    server: ResolvedServer<'_>,
    state: Option<&str>,
    request: QueryStoreRequest<'a>,
) -> Result<Option<QueryStoreCommand<'a>>, EngineRefusal> {
    require_owner(server)?;
    if state.is_some_and(|state| !state.eq_ignore_ascii_case("active") && !state.eq_ignore_ascii_case("pending")) {
        return Ok(None);
    }
    Ok(match request {
        QueryStoreRequest::Create(create) if !create.keys.is_empty() => Some(IndexCommand::Create(create)),
        QueryStoreRequest::Create(_) => None,
        QueryStoreRequest::Disable { target, read_members: ReadMemberCoverage::Complete } => {
            Some(IndexCommand::Disable(target))
        }
        QueryStoreRequest::Disable { read_members: ReadMemberCoverage::Incomplete, .. } => {
            Some(IndexCommand::ReviewReadMembers)
        }
    }
    .map(QueryStoreCommand))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryStoreAction {
    Create(CreateAdvice),
    Disable,
    ReviewReadMembers,
}

impl QueryStoreCommand<'_> {
    pub fn action(&self) -> QueryStoreAction {
        match &self.0 {
            IndexCommand::Create(create) => QueryStoreAction::Create(create.advice),
            IndexCommand::Disable(_) => QueryStoreAction::Disable,
            IndexCommand::ReviewReadMembers => QueryStoreAction::ReviewReadMembers,
        }
    }

    pub fn word(&self) -> Fix {
        let summary = match &self.0 {
            IndexCommand::Create(create) => match create.advice {
                CreateAdvice::IfSlow => {
                    t!("check.tuning_advice.create.fix.create_if_slow", table = create.target.table.as_str())
                }
                CreateAdvice::Manual => t!("check.tuning_advice.create.fix.create"),
                CreateAdvice::ManualOrAutomatic => t!("check.tuning_advice.create.fix.create_or_let_azure"),
            },
            IndexCommand::Disable(_) => t!("check.tuning_advice.drop.fix"),
            IndexCommand::ReviewReadMembers => t!("check.tuning_advice.drop.scope.fix"),
        };
        Fix { summary, sql: self.sql(), cost: None }
    }

    pub(crate) fn sql(&self) -> Option<SuggestedSql> {
        match &self.0 {
            IndexCommand::Create(create) => Some(create.sql()),
            IndexCommand::Disable(target) => Some(target.alter(sql::DISABLE_INDEX)),
            IndexCommand::ReviewReadMembers => None,
        }
    }
}

impl RecommendedCreate<'_> {
    fn sql(&self) -> SuggestedSql {
        if self.includes == self.original_includes
            && let Some(sql) = self.original_script
        {
            return SuggestedSql::engine_statement(sql);
        }
        let mut builder = self.target.create(false, sql::ON_INLINE);
        column_group(&mut builder, sql::SPACE_OPEN_PAREN, self.keys.iter().map(|name| (name, false)));
        column_group(&mut builder, sql::INCLUDE_INLINE, self.includes.iter().map(|name| (name, false)));
        builder.fragment(sql::ONLINE_INLINE);
        builder.build().into()
    }
}

fn require_owner(server: ResolvedServer<'_>) -> Result<(), EngineRefusal> {
    if server.engine().id() == ID { Ok(()) } else { Err(EngineRefusal::InvalidSource) }
}

fn column_list<'a>(columns: impl Iterator<Item = &'a SqlIdent>) -> String {
    format::list(&columns.map(ToString::to_string).collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::engine_policy::AnalysisPolicies;
    use culprit_model::{IndexState, Roster, ServerInfo, catalog::IndexStat};

    fn granted(fix: &Fix) -> Option<String> {
        fix.sql.as_ref().map(|sql| {
            sql.render(culprit_model::AdviceDisclosure::Granted, PROFILE.dialect(), PROFILE.grammar()).unwrap()
        })
    }

    fn server() -> ServerInfo {
        ServerInfo {
            engine: ID,
            product: String::new(),
            version: "16.0".into(),
            edition: Some("Standard Edition".into()),
            cloud: None,
            platform: None,
            database: "shop".into(),
            database_size_bytes: None,
            started_at: None,
            read_only_session: true,
            capabilities: Vec::new(),
            missing: Vec::new(),
        }
    }

    fn name(text: &str) -> SqlIdent {
        SqlIdent::new(text).unwrap()
    }

    #[test]
    fn widening_preserves_catalog_definition_and_distinguishes_unavailable_filter() {
        let wire = server();
        let roster = Roster::new([&PROFILE], &[]).unwrap();
        let server = ResolvedServer::open(&wire, roster.resolve(&ID).unwrap()).unwrap();
        let (schema, table, index) = (name("sales"), name("orders"), name("ix_orders"));
        let target = IndexTarget { schema: &schema, table: &table, name: &index };
        let keys = [IndexKey { column: name("code"), descending: true }];
        let includes = [name("status")];
        let index = ExistingIndex {
            target,
            keys: &keys,
            includes: &includes,
            filter: IndexFilter::CatalogPredicate("([status]='open')"),
            unique: true,
            clustered: false,
            primary_key: false,
            disabled: false,
            size_bytes: None,
        };
        let requested = [name("CODE"), name("total"), name("TOTAL")];
        let WideningDecision::Applicable(change) = assess_widening(server, &index, &requested).unwrap() else {
            panic!("qualified nonclustered index can be widened");
        };
        assert_eq!(change.action(), WideningAction::Widen { predicate: Some("([status]='open')") });
        assert_eq!(change.added_columns().map(SqlIdent::as_str).collect::<Vec<_>>(), ["total"]);
        assert_eq!(
            granted(&change.word()).as_deref(),
            Some(
                "CREATE UNIQUE NONCLUSTERED INDEX [ix_orders]
    ON [sales].[orders] ([code] DESC)
    INCLUDE ([status], [total])
    WHERE ([status]='open')
    WITH (DROP_EXISTING = ON);"
            ),
        );

        let unavailable = ExistingIndex { filter: IndexFilter::Unavailable, ..index };
        assert!(matches!(
            assess_widening(server, &unavailable, &requested).unwrap(),
            WideningDecision::Refused(WideningRefusal::DefinitionUnavailable)
        ));
        let disabled = ExistingIndex { disabled: true, clustered: true, ..unavailable };
        let WideningDecision::Applicable(change) = assess_widening(server, &disabled, &requested).unwrap() else {
            panic!("the original clustered index can be restored");
        };
        assert_eq!(change.action(), WideningAction::Restore);
        assert_eq!(change.added_columns().count(), 0);
        assert_eq!(granted(&change.word()).as_deref(), Some("ALTER INDEX [ix_orders] ON [sales].[orders] REBUILD;"));
    }

    /// A second rebuild would wait for the first one, and then do the same work again.
    #[test]
    fn a_disabled_index_that_may_be_getting_a_new_build_is_only_looked_at() {
        let roster = Roster::new([&PROFILE], &[]).unwrap();
        let policies = AnalysisPolicies::new([&crate::analysis_policy::ANALYSIS_POLICY]).unwrap();
        let advice = |state| {
            let mut index: IndexStat = serde_json::from_value(serde_json::json!({
                "schema": "sales", "table": "orders", "name": "ix_orders", "kind": "nonclustered",
                "columns": ["code"], "include": [], "is_unique": false, "is_primary_key": false,
                "is_clustered": false, "is_disabled": true
            }))
            .unwrap();
            index.state = Some(state);
            policies.modify_existing_index(
                &server(),
                roster.resolve(&ID).unwrap(),
                &index,
                &[name("total").to_string()],
            )
        };
        let ExistingIndexAdvice::Applicable(looked) = advice(IndexState::MaybeBuilding) else { panic!("it exists") };
        assert_eq!(looked.sql, None);
        for part in ["ix_orders", "sys.dm_db_index_operational_stats", "total"] {
            assert!(looked.summary.contains(part), "{part} is missing in {}", looked.summary);
        }
        let ExistingIndexAdvice::Applicable(rebuilt) = advice(IndexState::Disabled) else { panic!("it exists") };
        assert!(rebuilt.sql.is_some());
    }

    #[test]
    fn query_store_only_reuses_an_unchanged_pending_script_and_never_drops_an_index() {
        let wire = server();
        let roster = Roster::new([&PROFILE], &[]).unwrap();
        let server = ResolvedServer::open(&wire, roster.resolve(&ID).unwrap()).unwrap();
        let (schema, table, index) = (name("sales"), name("orders"), name("ix_orders"));
        let target = IndexTarget { schema: &schema, table: &table, name: &index };
        let keys = [name("code")];
        let includes = [name("payload")];
        let original_script = "CREATE NONCLUSTERED INDEX [ix_orders] ON [sales].[orders] ([code]) INCLUDE ([payload]);";
        let candidate = RecommendedCreate {
            target,
            keys: &keys,
            original_includes: &includes,
            includes: &includes,
            original_script: Some(original_script),
            advice: CreateAdvice::Manual,
        };
        let create = QueryStoreRequest::Create;
        assert!(assess_query_store_command(server, Some("Expired"), create(candidate)).unwrap().is_none());
        let approved = assess_query_store_command(server, Some("Pending"), create(candidate)).unwrap().unwrap();
        assert_eq!(approved.action(), QueryStoreAction::Create(CreateAdvice::Manual));
        assert_eq!(granted(&approved.word()).as_deref(), Some(original_script));

        let pruned = assess_query_store_command(
            server,
            Some("Active"),
            create(RecommendedCreate { includes: &[], ..candidate }),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            granted(&pruned.word()).as_deref(),
            Some("CREATE NONCLUSTERED INDEX [ix_orders] ON [sales].[orders] ([code]) WITH (ONLINE = ON);"),
        );

        let disable = |read_members| QueryStoreRequest::Disable { target, read_members };
        let incomplete =
            assess_query_store_command(server, None, disable(ReadMemberCoverage::Incomplete)).unwrap().unwrap();
        assert_eq!(incomplete.action(), QueryStoreAction::ReviewReadMembers);
        assert_eq!(incomplete.word().sql, None);
        let complete =
            assess_query_store_command(server, None, disable(ReadMemberCoverage::Complete)).unwrap().unwrap();
        assert_eq!(granted(&complete.word()).as_deref(), Some("ALTER INDEX [ix_orders] ON [sales].[orders] DISABLE;"));
    }
}
