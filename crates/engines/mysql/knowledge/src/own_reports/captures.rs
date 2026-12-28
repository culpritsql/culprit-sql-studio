//! A saved read of a server as its host lends it, for the tests of the reports.

use crate::{capture_dataset::MysqlCaptureDataset, facts::MysqlFact};
use culprit_model::{
    CaptureIdentity, MeasurementScope, NativeIdentity, Result, Roster, SharedResourceIdentity, SharedResourceKind,
    SourceContinuity, StateSourceCoverage, disclosure::SqlDisclosure, workload::StatementRuntimeDistribution,
};
use culprit_protocol::{
    CollectionTarget, DatasetFields, DiagnosticCaptureRef, NativeReadContext, ObservedSample, ObservedSourceId,
    SourcePartition,
    own_rows::SharedBody,
    saved_report::{Kept, OwnRead, ReadBody, ReadRow},
};

pub(super) type Fact = MysqlFact<(), (), ()>;

#[derive(Clone)]
pub(super) enum Body {
    Own(Box<Fact>),
    Distribution(Box<StatementRuntimeDistribution>),
}

#[derive(Clone)]
pub(super) struct Row {
    pub source: ObservedSourceId,
    pub key: String,
    pub body: Body,
}

impl Row {
    pub(super) fn own(source: &str, key: String, fact: Fact) -> Self {
        Self { source: ObservedSourceId::new(source), key, body: Body::Own(Box::new(fact)) }
    }

    pub(super) fn fact(&mut self) -> &mut Fact {
        let Body::Own(fact) = &mut self.body else { panic!("a body that belongs to no engine") };
        fact
    }
}

/// A capture whose receipt a host has checked.
#[derive(Clone)]
pub(super) struct Capture {
    pub context: NativeReadContext,
    pub source: &'static str,
    pub dataset: MysqlCaptureDataset,
    /// What each row says about the place that it was measured in.
    pub measured: MeasurementScope,
    pub scope: Option<Fact>,
    pub sources: Vec<StateSourceCoverage>,
    pub records: u32,
    pub rows: Vec<Row>,
}

impl Capture {
    pub(super) fn read<Report>(
        &self,
        kept: Kept<'_>,
        explain: impl FnOnce(&OwnRead<'_, Fact>) -> Result<Report>,
    ) -> Result<Report> {
        let capture = DiagnosticCaptureRef {
            capture: CaptureIdentity { observation_id: "original".into(), revision: None },
            manifest_sha256: String::new().into(),
            source_scope_id: "original-process".into(),
        };
        let rows = self.rows.iter().map(|row| ReadRow {
            sample: ObservedSample::plain(&row.source, &row.key, self.measured),
            body: match &row.body {
                Body::Own(fact) => ReadBody::Own(fact.as_ref()),
                Body::Distribution(point) => ReadBody::Shared(SharedBody::RuntimeDistribution(point)),
            },
            receipt: None,
        });
        explain(&OwnRead {
            context: self.context.clone(),
            execution: None,
            description: None,
            source: self.source,
            capture: &capture,
            dataset: DatasetFields::Native(self.dataset),
            continuity: &SourceContinuity::Unverified,
            scope: self.scope.as_ref(),
            sources: self.sources.iter().collect(),
            declared: &self.sources,
            records: self.records,
            rows: rows.collect(),
            kept,
        })
    }
}

/// A read of one server that lasted a second.
pub(super) fn context(member: SharedResourceIdentity) -> NativeReadContext {
    NativeReadContext {
        target: CollectionTarget::Shared(member.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(member), epoch: Some("original-process".into()) },
        observed_from: "2020-01-01T00:00:00Z".into(),
        observed_until: "2020-01-01T00:00:01Z".into(),
        database_writable: None,
    }
}

pub(super) fn instance(namespace: &str, native: &str) -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine: crate::ID,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new(namespace),
        native: NativeIdentity::new(native),
    }
}

/// What a reader without the grant for query text may see.
pub(super) fn redacted() -> SqlDisclosure {
    let roster = Roster::new([&culprit_mysql_portable::PROFILE], &[&crate::ID]).unwrap();
    SqlDisclosure::redacted(roster.require(&crate::ID).unwrap())
}
