//! Accounts that keep most of the prepared statements that the server allows. Once it has that many, it refuses a new one to
//! every account. <https://dev.mysql.com/doc/refman/8.4/en/server-system-variables.html#sysvar_max_prepared_stmt_count>
use crate::{
    MysqlCheck,
    facts::MysqlFact,
    invalid,
    own_scans::ServerAnalysis,
    reads::{
        Approval, CheckedRow, CheckedRows, DatasetRead, DeclaredRecipe, Flavor, Found, OnStandby, PointRead, ReadId,
        ReadRow, Recipe, Repeats, Saved, Shared, Texts, at_most,
        capture::{recipes::rights::INSTRUMENTS, resources::unsupported},
        native::{
            self,
            instance::{Identity, Platform},
        },
        one_statement,
        session::{QueryRead, Rec},
    },
};
use culprit_check_kit::{
    Applicability, CheckDecl, CheckText, Contributed, Decision, Diagnosis, Evidence, Judges, Scan, Tense, Verdict,
    Wording, Words, evidence::requirements::Requirement,
};
use culprit_model::{
    EngineId, EngineOwners, Fix, MeasurementScope, ObservationBounds, Result, SectionProvenance, Severity,
    SharedResourceIdentity, Source,
    finding::{Actionability, Category, Confidence, DashboardSignalSlot, Subject, SubjectKind},
    format,
    plan::digest,
    t,
};
use culprit_protocol::{RecipePurpose, derived_diagnosis::responsibility::Responsibility, saved_scan::ScanUse};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use ts_rs::TS;

const SOURCE: Source =
    Source { name: "prepared-statements-by-account", reads: Source::BY_NAME, delivers: &[], needs: INSTRUMENTS };

const QUERY: &str = "SELECT T.PROCESSLIST_USER AS account, COUNT(*) AS prepared,
 @@GLOBAL.max_prepared_stmt_count AS allowed
 FROM performance_schema.prepared_statements_instances P
 INNER JOIN performance_schema.threads T ON T.THREAD_ID=P.OWNER_THREAD_ID
 WHERE T.PROCESSLIST_USER IS NOT NULL GROUP BY T.PROCESSLIST_USER ORDER BY prepared DESC LIMIT ?";

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct MysqlPreparedByAccount {
    pub account: String,
    pub prepared: u32,
    /// By the whole server.
    pub allowed: u32,
}

impl ReadRow for MysqlPreparedByAccount {
    const TEXTS: Texts<Self> = Texts::None;
    const SHARED: Shared = Shared::Never;
    const SCOPE: fn(&Self) -> MeasurementScope = |_| MeasurementScope::Server;

    fn key(&self) -> Result<String> {
        Ok(digest(self.account.as_bytes()))
    }

    fn is_valid(&self) -> bool {
        !self.account.is_empty() && self.prepared > 0
    }
}

impl CheckedRow for MysqlPreparedByAccount {
    const SOURCE: &'static Source = &SOURCE;
    fn subject_key(&self) -> String {
        self.account.clone()
    }
}

pub struct PreparedByAccount;

impl DeclaredRecipe for PreparedByAccount {
    const RECIPE: Recipe<Self> = Recipe {
        id: ReadId::new("mysql.prepared-statements-by-account"),
        version: 1,
        purpose: RecipePurpose::Baseline,
        repeats: Repeats::EverySeconds(3600),
        approval: Approval::NotYet("not measured yet"),
        on_standby: OnStandby::Answers,
        rights: INSTRUMENTS,
        limit: at_most::<100>,
        statements: |_| Ok(vec![QUERY.into()]),
    };

    #[cfg(any(test, feature = "native-test-support"))]
    fn recordings() -> Vec<crate::reads::Recording> {
        let account = |name: &str, prepared: u64| {
            [("account", name.into()), ("prepared", prepared.into()), ("allowed", 16_382u64.into())]
        };
        let accounts = [account("shop", 15_870), account("report", 12)];
        crate::reads::Recording::of_both(|server| server.says(QUERY, accounts.clone()))
    }

    #[cfg(any(test, feature = "native-test-support"))]
    fn saves() -> serde_json::Value {
        serde_json::json!({ "account": "shop", "prepared": 15_870 })
    }
}

impl DatasetRead for PreparedByAccount {
    type Row = MysqlPreparedByAccount;
    const SAVED: Saved = Saved { source: SOURCE.name, capture: "mysql-prepared-statements-by-account" };
    const READ_BY: ScanUse<ServerAnalysis> =
        ScanUse::Read(ServerAnalysis::TheRowItself(CheckedRows::of::<MysqlPreparedByAccount>()));
}

impl PointRead for PreparedByAccount {
    type Proof = Identity;
    const PRODUCTS: &'static [Flavor] = &[Flavor::Mysql, Flavor::Mariadb];

    fn require(platform: &Platform) -> Result<()> {
        platform.performance_schema.then_some(()).ok_or_else(unsupported)
    }

    async fn rows(reader: &mut impl QueryRead, _: &Identity, limit: usize) -> Result<Found<MysqlPreparedByAccount>> {
        one_statement(reader, QUERY, limit, decode).await
    }

    fn belongs(_: &MysqlPreparedByAccount, _: &SharedResourceIdentity, _: &ObservationBounds) -> bool {
        true
    }
}

fn decode(row: &Rec) -> Result<MysqlPreparedByAccount> {
    let count = |field| native::integer(row, field)?.try_into().map_err(|_| invalid());
    Ok(MysqlPreparedByAccount {
        account: native::text(row, "account")?,
        prepared: count("prepared")?,
        allowed: count("allowed")?,
    })
}

const ENGINES: &[EngineId] = &[crate::ID];

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| CheckDecl {
    applicability: Applicability::Engines(ENGINES),
    // The accounts share the limit of their server.
    judges: Judges::RecordsOfAServerToo,
    dashboard_slot: Some(DashboardSignalSlot::OperationalHealth),
    ..CheckDecl::new(
        MysqlCheck::PreparedStatements,
        Category::Maintenance,
        Responsibility::ItsSubject,
        &[Requirement::Source(SOURCE.name)],
        || CheckText {
            title: t!("check.mysql.prepared_statements.info.title"),
            description: t!("check.mysql.prepared_statements.info.description"),
        },
    )
});

pub struct PreparedStatementsDiagnosis<'a>(Contributed<Vec<&'a MysqlPreparedByAccount>>);

impl<'a> PreparedStatementsDiagnosis<'a> {
    pub fn bind<Row, Read, Focus>(origin: SectionProvenance, observed: &[&'a MysqlFact<Row, Read, Focus>]) -> Self {
        let accounts = observed.iter().filter_map(|fact| match fact {
            MysqlFact::MysqlPreparedByAccount(account) => Some(&**account),
            _ => None,
        });
        Self(Contributed::new(origin, accounts.collect()))
    }
}

impl<'a> Diagnosis for PreparedStatementsDiagnosis<'a> {
    type Case<'s> = &'a MysqlPreparedByAccount;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    /// The account that has more than half of them is the one to look at, whoever gets the refusal.
    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let accounts = scan.contribution(&self.0)?.iter().filter(|account| account.prepared > account.allowed / 2);
        let found = accounts.map(|&account| Decision {
            subject_key: account.subject_key(),
            subject: Subject { kind: SubjectKind::Setting, name: "max_prepared_stmt_count".into() },
            evidence: Evidence::default(),
            facts: Default::default(),
            rate_basis: Default::default(),
            tense: Tense::Current,
            case: account,
        });
        Ok(found.collect())
    }

    fn verdict(&self, _: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: Category::Maintenance,
            severity: Severity::Medium,
            confidence: Confidence::High,
            actionability: Actionability::NeedsAttention,
        }
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        let MysqlPreparedByAccount { account, prepared, allowed } = case;
        let account = &format::name(account);
        let count = |number: &u32| format::count(f64::from(*number));
        Words {
            title: t!("check.mysql.prepared_statements.title", account = account),
            summary: t!(
                "check.mysql.prepared_statements.summary",
                account = account,
                prepared = count(prepared),
                allowed = count(allowed)
            ),
            fix: Some(Fix {
                summary: t!("check.mysql.prepared_statements.fix", account = account),
                sql: None,
                cost: None,
            }),
            verify: vec![t!("check.mysql.prepared_statements.verify")],
            impact_label: t!("check.mysql.prepared_statements.impact"),
            ..Default::default()
        }
    }
}

culprit_check_kit::diagnose!(PreparedStatementsDiagnosis<'_>);

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_check_kit::test_support::{ScanFixture, assert_reports, findings};

    #[test]
    fn only_an_account_with_more_than_half_of_them_is_named() {
        let account = |name: &str, prepared| {
            let row = MysqlPreparedByAccount { account: name.into(), prepared, allowed: 100 };
            assert!(row.is_valid());
            MysqlFact::<(), (), ()>::MysqlPreparedByAccount(Box::new(row))
        };
        let (shop, report) = (account("shop", 51), account("report", 50));
        let fixture = ScanFixture::shipped(&culprit_mysql_portable::PROFILE).admit();
        let found = findings(&fixture, &PreparedStatementsDiagnosis::bind(fixture.origin(), &[&shop, &report]));
        assert!(found[0].summary.contains("51"), "{}", found[0].summary);
        assert_reports("prepared-statements:shop", Severity::Medium, found);
    }
}
