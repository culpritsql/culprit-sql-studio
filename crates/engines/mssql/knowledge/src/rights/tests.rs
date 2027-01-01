use super::*;
use crate::activity::reads::visibility;
use crate::capture_recipes::{CaptureRead, DECLARED, Selects};
use crate::focused_recipe::{self, MssqlFocusedRecipeKind};
use crate::platform::{BOXED_EDITIONS, ENGINE_EDITION_AZURE_SQL_DATABASE, ENGINE_EDITION_MANAGED_INSTANCE};
use crate::reads::Tried;
use crate::source_read::{self, MssqlQuestion};
use culprit_model::SharedResourceKind;
use culprit_protocol::{CollectionBudget, recipes::RecipeSubject};
use std::collections::BTreeSet;

mod names;

/// Any login that may see a table may also see how old its statistics are.
const OPEN_VIEWS: &[&str] = &["sys.dm_db_stats_properties"];

/// The platforms that can answer a read, from its editions and from what it reads.
fn platforms(read: &CaptureRead) -> BTreeSet<Platform> {
    let instance = RecipeSubject::Shared(SharedResourceKind::Instance);
    let boxed = BOXED_EDITIONS.iter().any(|edition| read.advertised_on(*edition));
    let azure = read.advertised_on(ENGINE_EDITION_AZURE_SQL_DATABASE);
    let managed = read.advertised_on(ENGINE_EDITION_MANAGED_INSTANCE);
    [
        (boxed, Platform::Since2022),
        (boxed, Platform::Before2022),
        (managed, Platform::ManagedInstance),
        // Azure SQL Database has no instance of its own to ask.
        (azure && read.subjects.iter().any(|subject| *subject != instance), Platform::Azure),
    ]
    .into_iter()
    .filter_map(|(runs, platform)| runs.then_some(platform))
    .collect()
}

#[test]
fn every_read_names_its_right_on_each_platform_that_can_answer_it() {
    let mut wrong = Vec::new();
    for read in DECLARED {
        let everywhere = matches!(read.rights.each, [only] if only.on.is_empty());
        let named: BTreeSet<_> = read.rights.each().flat_map(|right| right.on).copied().collect();
        let known: BTreeSet<_> = named.iter().filter(|platform| !POOLED.contains(platform)).copied().collect();
        if !everywhere && known != platforms(read) {
            wrong.push((read.id, named, platforms(read)));
        }
    }
    assert!(wrong.is_empty(), "read, platforms of its rights, platforms it runs on: {wrong:#?}");
}

/// The views and tables of a read that a login doesn't see by itself.
fn closed(read: &CaptureRead) -> BTreeSet<String> {
    let sql = read.sql.templates(&CollectionBudget::upper_limits()).unwrap().join("\n").to_lowercase();
    let names = sql.split(|letter: char| !(letter.is_ascii_alphanumeric() || "._".contains(letter)));
    names
        .filter(|name| name.contains("sys.dm_") || name.starts_with("msdb.dbo."))
        .filter(|name| !OPEN_VIEWS.contains(name))
        .map(str::to_owned)
        .collect()
}

#[test]
fn a_read_declares_the_rights_that_open_what_its_statements_name() {
    let mut wrong = Vec::new();
    for read in DECLARED {
        let views = closed(read);
        let reads_state = views.iter().any(|name| name.contains("sys.dm_"));
        for right in read.rights.each() {
            if right.all().any(Permission::shows_a_state) != reads_state {
                wrong.push((read.id, right, format!("{views:?}")));
            }
            let of_azure = right.on.iter().all(|platform| *platform == Platform::Azure || POOLED.contains(platform));
            for table in views.iter().filter(|name| name.starts_with("msdb.dbo.")) {
                let opens =
                    |of: Permission| matches!(of, Permission::Rows(_)) && of.name().ends_with(&format!(" {table}"));
                if !of_azure && !right.all().any(opens) {
                    wrong.push((read.id, right, table.clone()));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "read, right, what it doesn't fit: {wrong:#?}");
}

#[test]
fn the_declared_rights_are_the_ones_that_a_read_of_the_server_checks_and_that_a_person_is_told() {
    let told = visibility::missing_right().render();
    for right in SERVER_STATE.named {
        assert!(visibility::SERVER_STATE.contains(right.right), "{right} isn't checked");
        assert!(told.contains(right.right), "{right} isn't in: {told}");
    }
}

/// A role on the server is more than a login needs for its own database, so a person reads what is known without it.
#[test]
fn a_follow_up_that_needs_a_role_on_the_server_says_what_is_known_without_it() {
    let mut silent = Vec::new();
    let is_role = |right: Right| right.all().any(|of| matches!(of, Permission::Role(_)));
    for read in DECLARED.iter().filter(|read| read.rights.each().any(is_role)) {
        let asked: Vec<_> = MssqlQuestion::ALL.iter().map(|question| source_read::definition(*question)).collect();
        let told = match read.selects {
            // No incident asks these. Whoever asks is told that the read was refused, and why.
            Selects::Focused(crate::reads::kinds_of_reads!()) => continue,
            Selects::Focused(kind) => focused_recipe::missing_right(kind),
            Selects::Question(question) => source_read::definition(question).policy.missing_right.map(|told| told()),
            Selects::Dataset(dataset) => {
                let question = asked.iter().find(|question| question.dataset == dataset);
                let Some(question) = question else { continue };
                question.policy.missing_right.map(|told| told())
            }
            _ => continue,
        };
        let Some(told) = told.map(|told| told.render()) else {
            silent.push(read.id);
            continue;
        };
        assert!(!told.contains("STATE") && !told.contains("##"), "the read itself declares its right: {told}");
    }
    assert!(silent.is_empty(), "{silent:?}");
}

/// SQL Server 2022 answers the question what a page belongs to with the errors 300 and 297 for a login with `VIEW DATABASE
/// STATE` and `VIEW DATABASE PERFORMANCE STATE`. SQL Server 2019 answers it with the error 300 for one with `VIEW DATABASE
/// STATE`, also about its own database.
#[test]
fn on_sql_server_a_right_on_the_database_does_not_show_what_a_page_belongs_to() {
    let on = |rights: Rights, platform| {
        rights.each().filter(|right| right.on.contains(&platform)).flat_map(Right::all).collect::<Vec<_>>()
    };
    let of_the_server = [(Platform::Since2022, View::PerformanceState), (Platform::Before2022, View::State)];
    for (platform, right) in of_the_server.map(|(platform, shows)| (platform, Permission::Server(shows))) {
        assert_eq!(on(PAGE_OWNER, platform), [right]);
        assert_eq!(on(PAGE_OWNER, platform), on(STATE, platform));
    }
}

#[test]
fn several_rights_are_one_text_and_a_table_after_a_table_is_only_its_name() {
    let [since_2022, .., azure] = AGENT_JOBS.named else { panic!("{AGENT_JOBS:?}") };
    assert_eq!(
        since_2022.right,
        "VIEW SERVER PERFORMANCE STATE + SELECT ON msdb.dbo.sysjobs + sysjobsteps + sysjobhistory + sysjobactivity + \
         syssessions"
    );
    assert_eq!((azure.right, azure.on), ("VIEW DATABASE STATE", ["Azure SQL Database"].as_slice()));
    let [counters, _] = COUNTERS_BY_NAME.named else { panic!("{COUNTERS_BY_NAME:?}") };
    assert_eq!(counters.right, "VIEW SERVER PERFORMANCE STATE + VIEW ANY DATABASE");
    let every_row =
        |rights: Rights| rights.named.iter().map(|right| (right.right, right.every_row)).collect::<Vec<_>>();
    assert_eq!(every_row(DEFINITION), [("VIEW DEFINITION", Some("VIEW DEFINITION"))]);
    assert_eq!(
        every_row(OBJECT_STATE),
        [
            ("VIEW DATABASE PERFORMANCE STATE", Some("VIEW DEFINITION")),
            ("VIEW DATABASE STATE", Some("VIEW DEFINITION"))
        ]
    );
}

/// People grant what a gap names. So Culprit never asks for a right that lets its login change something.
#[test]
fn a_declared_right_only_reads() {
    const TO_CHANGE: [&str; 4] = ["ALTER", "CONTROL", "CREATE", "IMPERSONATE"];
    let mut wrong = Vec::new();
    let parts = |read: &CaptureRead| Tried::of(read).parts.iter().map(|part| part.rights);
    let of_reads =
        DECLARED.iter().flat_map(|read| parts(read).chain([read.rights]).map(|rights| (read.id, rights.named)));
    let of_sources = crate::sources::ALL.iter().map(|source| (source.name, source.needs));
    for (name, right) in
        of_reads.chain(of_sources).flat_map(|(name, rights)| rights.iter().map(move |right| (name, right)))
    {
        if right.right.split(|letter: char| !letter.is_alphanumeric()).any(|word| TO_CHANGE.contains(&word)) {
            wrong.push((name, right.to_string()));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// So a play on a database in a pool counts for Basic, S0 and S1 as well: Microsoft's pages keep the same from a login there.
#[test]
fn a_role_that_a_pool_wants_is_the_one_of_the_small_service_objectives_too() {
    let mut roles = 0;
    for read in DECLARED {
        let of_parts = Tried::of(read).parts.iter().flat_map(|part| part.rights.each());
        for right in read.rights.each().chain(of_parts) {
            let pooled = right.on.iter().filter(|platform| POOLED.contains(platform)).count();
            assert!(pooled == 0 || right.on == POOLED, "{} wants {right:?}", read.id);
            roles += usize::from(pooled > 0);
        }
    }
    assert!(roles > 0);
}

#[test]
fn a_right_is_named_with_its_platforms() {
    let named: Vec<_> = BACKUP_HISTORY.named.iter().map(DeclaredRight::to_string).collect();
    assert_eq!(
        named,
        [
            "VIEW SERVER PERFORMANCE STATE + SELECT ON msdb.dbo.backupset (SQL Server 2022+)",
            "VIEW SERVER STATE + SELECT ON msdb.dbo.backupset (SQL Server 2012-2019, Azure SQL Managed Instance)",
            "VIEW DATABASE STATE (Azure SQL Database)",
            "##MS_ServerStateReader## (Azure SQL elastic pool, Basic, S0, S1)",
        ]
    );
}

#[test]
fn a_statement_that_catches_a_refusal_knows_every_error_of_a_missing_right() {
    let errors = [229, 230, 262, 297, 300, 371, 15247];
    assert!(errors.into_iter().all(visibility::is_missing_right));
    assert!(![0, 22, 71, 207, 208, 916, 1222].into_iter().any(visibility::is_missing_right));
    let mut catching = 0;
    for read in DECLARED {
        let sql = read.sql.templates(&CollectionBudget::upper_limits()).unwrap().join("\n");
        let lists = sql.split("IN(").skip(1).filter_map(|rest| rest.split(')').next());
        for list in lists.map(|list| list.split(',').map(str::trim).collect::<BTreeSet<_>>()) {
            if list.contains("229") || list.contains("297") {
                catching += 1;
                let missing: Vec<_> =
                    errors.iter().filter(|error| !list.contains(error.to_string().as_str())).collect();
                assert!(missing.is_empty(), "{} takes {missing:?} for a failure", read.id);
            }
        }
    }
    assert!(catching > 0);
}
