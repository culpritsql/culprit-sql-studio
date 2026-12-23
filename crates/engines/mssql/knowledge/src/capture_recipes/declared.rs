//! One row per capture recipe: what it asks, what it may spend and send, and which native request answers it.
//!
//! The provider's budget and SQL templates and Workspace's registration come from the row, so no other list names the
//! recipe. The rows have no names of their own, so none can be written and left out.
use super::{CaptureLimit, GuardedRead, NativeRecipe};
use crate::activity::reads::held::telemetry::resources;
use crate::focused_recipe::{self, MssqlFocusedRecipeKind};
use crate::local_source::Detail;
use crate::safety::{Admission, DeclaredSql, activity};
use crate::sources::{self, SCAN_SOURCES};
use culprit_model::SharedResourceKind;
use culprit_protocol::RecipePurpose;
use culprit_protocol::recipes::RecipeSubject;
use culprit_protocol::scan_sources::same_id;

/// Every column is required. A recipe that has no value for one says so in its row.
pub struct CaptureRead {
    pub id: &'static str,
    pub version: u32,
    pub purpose: RecipePurpose,
    /// Leads to the row of the dataset it fills, so the recipe doesn't name the dataset again.
    pub selects: Selects,
    pub subjects: &'static [RecipeSubject],
    /// An empty list means every edition.
    pub editions: &'static [i64],
    /// The sources whose coverage the capture reports.
    pub sources: &'static [&'static str],
    pub limit: CaptureLimit,
    /// The statements a built-in profile admits. A scripted server refuses a read that sends another one, and a row
    /// with one that is never sent.
    pub sql: DeclaredSql,
    pub reader: Reader,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Selects {
    Focused(MssqlFocusedRecipeKind),
}

/// The native request that answers a recipe. Workspace opens each one, and recipes can share it.
#[derive(Clone, Copy)]
pub enum Reader {
    CompilerAdmission,
}

impl CaptureRead {
    pub fn native(&'static self) -> NativeRecipe {
        NativeRecipe {
            id: self.id,
            version: self.version,
            editions: self.editions,
            limit: self.limit,
            guard: Some(GuardedRead::Declared(&self.sql)),
        }
    }

    const fn runs_on_shared_resource(&self) -> bool {
        let mut index = 0;
        while index < self.subjects.len() {
            if matches!(self.subjects[index], RecipeSubject::Shared(_)) {
                return true;
            }
            index += 1;
        }
        false
    }
}

pub const DECLARED: &[CaptureRead] = &[
    CaptureRead {
        id: "mssql.focused-compiler-admission",
        version: 4,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Focused(MssqlFocusedRecipeKind::CompilationAdmission),
        subjects: &[RecipeSubject::Database],
        editions: &[],
        sources: &[sources::COMPILATION_GATEWAYS.name],
        limit: CaptureLimit::Source(resources::compiler_budget),
        sql: DeclaredSql {
            admission: Admission::EndpointOrAzure(Detail::Activity),
            statements: |admission, _| Ok(activity::compiler(admission)),
        },
        reader: Reader::CompilerAdmission,
    },
    CaptureRead {
        id: "mssql.focused-shared-compiler-admission",
        version: 4,
        purpose: RecipePurpose::Investigation,
        selects: Selects::Focused(MssqlFocusedRecipeKind::CompilationAdmission),
        subjects: &[RecipeSubject::Shared(SharedResourceKind::Instance)],
        editions: &[],
        sources: &[sources::COMPILATION_GATEWAYS.name],
        limit: CaptureLimit::Source(resources::compiler_budget),
        sql: DeclaredSql {
            admission: Admission::Endpoint(Detail::Activity),
            statements: |admission, _| Ok(activity::compiler(admission)),
        },
        reader: Reader::CompilerAdmission,
    },
];

/// The columns that have to agree with another list or row are compared while this crate compiles.
const _: () = {
    let mut index = 0;
    while index < DECLARED.len() {
        let read = &DECLARED[index];
        let mut source = 0;
        while source < read.sources.len() {
            assert!(
                SCAN_SOURCES.archive.accounts_for(read.sources[source]),
                "a declared recipe reports a source that is in neither sources::ALL nor the archive's own list"
            );
            source += 1;
        }
        let Selects::Focused(kind) = read.selects;
        let mut shared = false;
        let mut other = 0;
        while other < DECLARED.len() {
            assert!(other == index || !same_id(read.id, DECLARED[other].id), "two declared recipes have the same ID");
            let Selects::Focused(asked) = DECLARED[other].selects;
            shared |= asked as u8 == kind as u8 && DECLARED[other].runs_on_shared_resource();
            other += 1;
        }
        assert!(
            shared == focused_recipe::rules(kind).shared_execution,
            "a focused question runs on a shared resource only if both its rules and one of its recipes say so"
        );
        index += 1;
    }
};
