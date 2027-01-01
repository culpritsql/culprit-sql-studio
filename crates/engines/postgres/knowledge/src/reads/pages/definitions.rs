//! What the lists of definitions have in common: the server hashes the text of a definition and keeps it.
use crate::{
    family::{
        catalog::{object_type_of, source_of},
        declared::Recipe,
    },
    instance::{Metadata, MetadataCatalogs},
    paged_capture::PageRow,
    reads::{
        declaration::PAGES,
        native::catalog::{DefinitionRead, DefinitionText},
        page::{Form, NamesItsServer, Once, Page, one_text, only},
    },
};
use culprit_model::{
    MeasurementScope,
    catalog::{CatalogEvidence, NativeCatalogDefinition},
    error::DeclaredRight,
};
use culprit_protocol::{
    CatalogDefinitionKind as Kind, RecipePurpose,
    declared_reads::{Approval, OnStandby, ReadId, Repeats},
    recipes::RecipeSubject,
};

pub(super) trait Definitions: 'static {
    const KIND: Kind;
}

pub(super) const fn recipe<R: Definitions>(id: ReadId<R>, version: u32, rights: &'static [DeclaredRight]) -> Recipe<R> {
    Recipe {
        id,
        version,
        purpose: RecipePurpose::Investigation,
        subjects: &[RecipeSubject::Database],
        repeats: Repeats::WhenAsked,
        approval: Approval::NotYet("Only a scan compares the schema."),
        on_standby: OnStandby::Answers,
        sources: const { &[source_of(R::KIND)] },
        limit: PAGES,
        rights,
    }
}

pub(super) const fn page<R: Definitions>() -> Page {
    Page {
        capture: object_type_of(R::KIND),
        catalogs: MetadataCatalogs::Statements,
        names_its_server: NamesItsServer::Approved,
        measured_like: None,
        is_of_its_server: false,
        needs_full_visibility: false,
        sources: |_| only(source_of(R::KIND)),
        source_of: |row| match row {
            PageRow::Catalog(kind, _) if *kind == R::KIND => Some(source_of(*kind)),
            _ => None,
        },
        is_whole: |_, _| true,
        same_server: Metadata::same_source,
        servers: one_text,
        form: Form::Once(Once {
            sql: |asked| Ok(read::<R>(asked.server).sql(asked.limit)),
            parameter: None,
            decode: |row, answering| {
                let row = read::<R>(answering.server).decode(row)?;
                let row = row.bind(R::KIND, &answering.server.database_oid_string())?;
                Ok(PageRow::Catalog(R::KIND, evidence(R::KIND, row)))
            },
        }),
    }
}

fn read<R: Definitions>(server: &Metadata) -> DefinitionRead {
    DefinitionRead::new(R::KIND, server.version, DefinitionText::Withheld)
}

/// The statistics of a column are numbers that the server measured, and the others are definitions.
fn evidence(kind: Kind, row: NativeCatalogDefinition) -> CatalogEvidence {
    if kind == Kind::Statistics {
        row.measured(MeasurementScope::Database, vec![])
    } else {
        CatalogEvidence::Definition(Box::new(row))
    }
}
