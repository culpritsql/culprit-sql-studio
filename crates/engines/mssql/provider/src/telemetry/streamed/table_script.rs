//! Servers that answer a read of the table as it was recorded. So a new read needs no script of its own.
use crate::value::{Rec, Val};
#[cfg(all(feature = "native-test-support", debug_assertions))]
use crate::{MssqlProvider, read::scripted};
use culprit_mssql_knowledge::{
    activity::reads::held::database_context::fixture::row as database_context,
    capture_recipes::{CaptureRead, DECLARED},
    instance::{
        AUTHORITY_CHECKS,
        fixture::{azure_metadata, epoch, metadata},
    },
    plan_cache::reads::cache_entry_memory::fixture::AT,
    query_store::reads::{catalog_sql::EDITION, history::state_fixture::pressure},
    reads::{DatasetRead, DeclaredRead, PagedRead, PointRead, RECORDED_DATABASE, ReadVisitor},
    resources::reads::history::fixture::instance_pressure_row,
    row::replace,
    safety::{Admission, Owner},
    session::CLOCK,
};
use std::sync::Arc;

/// A server of each product that a read can admit. Its other editions answer like the first one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::telemetry) enum Product {
    SqlServer = 3,
    AzureDatabase = 5,
    ManagedInstance = 8,
}

/// The parts of a statement, and the rows that it gets.
type Answer = (&'static [&'static str], Vec<Rec>);

/// One server of each product that the read admits, with each of its recordings.
pub(in crate::telemetry) fn played<R: DatasetRead>(read: &CaptureRead) -> Vec<(Product, Vec<Answer>)> {
    let on = |product: Product| {
        R::recordings().into_iter().map(move |recording| {
            let rows = recording.into_iter();
            let rows = rows.map(|(parts, rows)| (parts, rows.iter().map(in_this_database).collect()));
            (product, proofs(product).into_iter().chain(rows).collect())
        })
    };
    admitted(read).into_iter().flat_map(on).collect()
}

fn admitted(read: &CaptureRead) -> Vec<Product> {
    let mut products = match read.sql.admission {
        Admission::Endpoint(_) => vec![Product::SqlServer],
        Admission::Azure(_) => vec![Product::AzureDatabase],
        Admission::EndpointOrAzure(_) => vec![Product::SqlServer, Product::AzureDatabase],
        Admission::State(owners) => owners.iter().flat_map(of_owner).copied().collect(),
    };
    products.retain(|product| read.editions.is_empty() || read.editions.contains(&(*product as i64)));
    assert!(!products.is_empty(), "{} admits no server", read.id);
    products
}

fn of_owner(owner: &Owner) -> &'static [Product] {
    match owner {
        Owner::LocalDatabase => &[Product::SqlServer, Product::ManagedInstance],
        Owner::AzureDatabase => &[Product::AzureDatabase],
        other => panic!("{other:?} has more than one database"),
    }
}

/// What proves the server, the database, its clock and the load. Every read asks for them in the same way, and all at one
/// time.
fn proofs(product: Product) -> Vec<Answer> {
    let edition = Val::Int(product as i64);
    let at_the_proof = |row: &Rec| vec![replace(row, &[("observed_at", Val::Text(AT.into()))])];
    let clock = Rec::of(&[("observed_at", Val::Null), ("metadata_visibility", Val::Int(1))]);
    let server = match product {
        Product::AzureDatabase => azure_metadata(),
        _ => replace(&metadata(), &[("edition", edition.clone()), ("major", Val::Text("16".into()))]),
    };
    vec![
        (&[AUTHORITY_CHECKS[0]], vec![server]),
        (&[AUTHORITY_CHECKS[1]], vec![epoch(100)]),
        (&["AS catalog_database_id,sd.name AS catalog_database_name"], vec![database_context(product as i64)]),
        (&["sys.dm_db_resource_stats"], vec![pressure(false)]),
        (&["scheduler_population_rows"], at_the_proof(&instance_pressure_row())),
        (
            &["sys.dm_user_db_resource_governance WHERE database_id=DB_ID() AND database_name=DB_NAME()"],
            vec![super::fixture_stream::identity()],
        ),
        (&[CLOCK], at_the_proof(&clock)),
        (&[EDITION], vec![Rec::of(&[("edition", edition)])]),
    ]
}

fn in_this_database(row: &Rec) -> Rec {
    if crate::read::integer(row, "database_id").is_ok_and(|database| database == RECORDED_DATABASE) {
        return replace(row, &[("database_id", Val::Int(7))]);
    }
    row.clone()
}

/// Opens the read as the host does, on each of its servers.
#[cfg(all(feature = "native-test-support", debug_assertions))]
pub fn providers(read: DeclaredRead) -> Vec<MssqlProvider> {
    struct Providers(&'static CaptureRead);
    impl ReadVisitor for Providers {
        type Output = Vec<Vec<Answer>>;
        fn point<R: PointRead>(self) -> Self::Output {
            played::<R>(self.0).into_iter().map(|(_, answers)| answers).collect()
        }
        fn paged<R: PagedRead>(self) -> Self::Output {
            played::<R>(self.0).into_iter().map(|(_, answers)| answers).collect()
        }
    }
    let row = DECLARED.iter().find(|row| row.id == read.recipe().id).unwrap();
    let provider = |answers: Vec<Answer>| {
        let answered = move |sql: &str, _: &[_], _: usize| {
            let answer = answers.iter().find(|(parts, _)| parts.iter().all(|part| sql.contains(part)));
            (Ok(answer.unwrap_or_else(|| panic!("the recording has no answer for:\n{sql}")).1.clone()), None)
        };
        scripted::scan_provider("fixture.invalid", 1433, Arc::new(answered)).unwrap()
    };
    read.visit(Providers(row)).into_iter().map(provider).collect()
}
