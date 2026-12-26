//! Publication hooks receive typed, authenticated inputs. The existing physical schema owns the output values.
use crate::analytical::schema::ProjectedRow;
use culprit_model::{EngineId, Result, error_detail::DeliveryProblem};
use culprit_protocol::TelemetryStream;
use std::{cmp::Ordering, collections::BTreeMap};

pub struct PublicationSource<'a, S> {
    source: &'a S,
}
impl<'a, S> PublicationSource<'a, S> {
    pub fn new(source: &'a S) -> Self {
        Self { source }
    }
    pub fn source(&self) -> &'a S {
        self.source
    }
}

pub struct PublicationRow<'a, S, R> {
    pub(crate) source: &'a S,
    pub(crate) row: &'a R,
}
impl<'a, S, R> PublicationRow<'a, S, R> {
    pub fn new(source: &'a S, row: &'a R) -> Self {
        Self { source, row }
    }
    pub fn source(&self) -> &'a S {
        self.source
    }
    pub fn row(&self) -> &'a R {
        self.row
    }
}

/// A read declaration supplies meaning. Evidence retains the original receipt and the table layout.
pub trait PublicationDomain<S, R>: Send + Sync {
    fn observation(&self, source: PublicationSource<'_, S>) -> Result<serde_json::Value>;
    fn prepare_row(&self, input: &mut ProjectedRow, row: PublicationRow<'_, S, R>) -> Result<()>;
}

type ObservationProjection<S> = fn(PublicationSource<'_, S>) -> Result<serde_json::Value>;
pub type RowPreparation<S, R> = fn(&mut ProjectedRow, PublicationRow<'_, S, R>) -> Result<()>;

/// Existing capture discriminators. This key is never written to the manifest or table.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicationKey<D, K> {
    pub owner: EngineId,
    pub stream: TelemetryStream,
    pub dataset: D,
    pub fact_kind: K,
}
impl<D: Ord, K: Ord> Ord for PublicationKey<D, K> {
    fn cmp(&self, other: &Self) -> Ordering {
        (&self.owner, self.stream.file_name(), &self.dataset, &self.fact_kind).cmp(&(
            &other.owner,
            other.stream.file_name(),
            &other.dataset,
            &other.fact_kind,
        ))
    }
}
impl<D: Ord, K: Ord> PartialOrd for PublicationKey<D, K> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Keys are derived from the admitted source and row by composition. The key stays in memory.
pub struct PublicationDeclarations<S, R, K> {
    observation: ObservationProjection<S>,
    key: fn(&S, &R) -> Result<K>,
    rows: BTreeMap<K, RowPreparation<S, R>>,
}
impl<S, R, K: Ord> PublicationDeclarations<S, R, K> {
    pub fn new(
        observation: ObservationProjection<S>,
        key: fn(&S, &R) -> Result<K>,
        declarations: impl IntoIterator<Item = (K, RowPreparation<S, R>)>,
    ) -> Result<Self> {
        let mut rows = BTreeMap::new();
        for (key, declaration) in declarations {
            if rows.insert(key, declaration).is_some() {
                return Err(DeliveryProblem::InvalidContract.error());
            }
        }
        Ok(Self { observation, key, rows })
    }
}
impl<S, R, K: Ord + Send + Sync> PublicationDomain<S, R> for PublicationDeclarations<S, R, K> {
    fn observation(&self, source: PublicationSource<'_, S>) -> Result<serde_json::Value> {
        (self.observation)(source)
    }

    fn prepare_row(&self, input: &mut ProjectedRow, row: PublicationRow<'_, S, R>) -> Result<()> {
        let key = (self.key)(row.source(), row.row())?;
        let prepare = self.rows.get(&key).ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
        prepare(input, row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::{EngineId, ErrorDetail};
    use culprit_protocol::TelemetryStream;
    use serde_json::{Value, json};

    type Key = PublicationKey<&'static str, &'static str>;
    type Row = (TelemetryStream, &'static str, &'static str);
    type Declarations = PublicationDeclarations<EngineId, Row, Key>;

    fn observation(source: PublicationSource<'_, EngineId>) -> Result<Value> {
        Ok(json!({ "owner": source.source() }))
    }

    fn key(owner: &EngineId, row: &Row) -> Result<Key> {
        Ok(PublicationKey { owner: owner.clone(), stream: row.0, dataset: row.1, fact_kind: row.2 })
    }

    fn prepare(input: &mut ProjectedRow, row: PublicationRow<'_, EngineId, Row>) -> Result<()> {
        *input = ProjectedRow::from_cells([("Caption", json!(row.row().2))])?;
        Ok(())
    }

    #[test]
    fn declarations_refuse_duplicate_keys_and_never_fill_missing_owners() {
        let stream = TelemetryStream::OperationalSamples;
        let row = (stream, "dataset", "fact");
        let owner = EngineId::from_static("test-owner");
        let registration = key(&owner, &row).unwrap();
        assert!(
            Declarations::new(
                observation,
                key,
                [(registration.clone(), prepare as RowPreparation<_, _>), (registration.clone(), prepare),]
            )
            .is_err()
        );
        let registry = Declarations::new(observation, key, [(registration, prepare as RowPreparation<_, _>)]).unwrap();
        let mut value = ProjectedRow::default();
        let foreign = EngineId::from_static("different-owner");
        let error = registry.prepare_row(&mut value, PublicationRow { source: &foreign, row: &row }).unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)));
        assert_eq!(value, ProjectedRow::default());
        registry.prepare_row(&mut value, PublicationRow { source: &owner, row: &row }).unwrap();
        assert_eq!(value, ProjectedRow::from_cells([("Caption", json!("fact"))]).unwrap());
    }
}
