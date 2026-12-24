//! A held stream seeks by the first incomplete native plan and replica.
//! A continuation is valid only on the reader that issued it.
use super::{description::Description, sql::HistoryStep};
use crate::row::{NativeRow, integer, invalid_data as malformed, optional_integer};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;
use culprit_protocol::{CollectionStop, MAX_CURSOR_BYTES, TelemetryStream};
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, serde::Serialize)]
struct Key {
    plan: i64,
    replica: Option<i64>,
}

impl Key {
    fn read(row: &NativeRow, description: &Description) -> Result<Self> {
        let plan = integer(row, "plan_id")?;
        let replica = optional_integer(row, "replica_group_id")?;
        let history = &description.history;
        if !(0..description.plan_upper_bound).contains(&plan)
            || history.settings.layout.partitioned != replica.is_some()
            || replica.is_some_and(|group| {
                group < 0
                    || (!history.replica_group_ids.is_empty()
                        && !history.replica_group_ids.contains(&group.to_string()))
            })
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(Self { plan, replica })
    }
}

#[derive(Default)]
enum Position {
    #[default]
    First,
    Continue {
        key: Key,
        token: String,
    },
    Drained,
}

#[derive(Default)]
pub(super) struct Cursor {
    position: Position,
    groups: BTreeSet<i64>,
}

pub(super) struct Page {
    keys: Vec<Key>,
    next: Option<Key>,
}

impl Page {
    pub(super) fn len(&self) -> usize {
        self.keys.len()
    }
}

impl Cursor {
    pub(super) fn bind(
        &self,
        token: Option<&str>,
        upper: i64,
        parameters: &mut Vec<SqlParameter>,
    ) -> Result<HistoryStep> {
        match (&self.position, token) {
            (Position::First, None) => Ok(HistoryStep::First),
            (Position::Continue { key, token: expected }, Some(token)) if expected == token => {
                parameters.extend([SqlParameter::Integer(key.plan), SqlParameter::Integer(upper)]);
                if let Some(group) = key.replica {
                    parameters.push(SqlParameter::Integer(group));
                }
                Ok(HistoryStep::Continue)
            }
            _ => Err(malformed()),
        }
    }

    pub(super) fn inspect(&self, rows: &[NativeRow], description: &Description, limit: usize) -> Result<Page> {
        let keys = rows.iter().map(|row| Key::read(row, description)).collect::<Result<_>>()?;
        self.split(keys, limit)
    }

    fn split(&self, mut keys: Vec<Key>, limit: usize) -> Result<Page> {
        if keys.len() > limit + 1
            || !keys.is_sorted()
            || matches!(self.position, Position::Continue { key, .. } if keys.first() != Some(&key))
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let next = keys.get(limit).copied();
        if let Some(first_unfinished) = next {
            let count = keys.partition_point(|key| *key < first_unfinished);
            if count == 0 {
                return Err(CollectionStop::RowLimit.error());
            }
            keys.truncate(count);
        }
        Ok(Page { keys, next })
    }

    pub(super) fn accept(
        &mut self,
        stream: TelemetryStream,
        interval: &str,
        page: Page,
    ) -> std::result::Result<Option<String>, CollectionStop> {
        self.groups.extend(page.keys.iter().filter_map(|key| key.replica));
        if self.groups.len()
            > culprit_model::workload::MAX_RUNTIME_POPULATIONS
                .min(culprit_protocol::runtime_population::MAX_QUERY_HISTORY_DIMENSION_VALUES)
        {
            return Err(CollectionStop::RowLimit);
        }
        let Some(key) = page.next else {
            self.position = Position::Drained;
            return Ok(None);
        };
        let token = serde_json::to_string(&(stream, interval, key)).map_err(|_| CollectionStop::InvalidPage)?;
        if token.len() > MAX_CURSOR_BYTES {
            return Err(CollectionStop::InvalidPage);
        }
        self.position = Position::Continue { key, token: token.clone() };
        Ok(Some(token))
    }

    pub(super) fn drain(&mut self) {
        self.position = Position::Drained;
    }

    pub(super) fn drained_groups(&self) -> Option<&BTreeSet<i64>> {
        matches!(self.position, Position::Drained).then_some(&self.groups)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use TelemetryStream::QueryRuntime;

    fn key(plan: i64, replica: Option<i64>) -> Key {
        Key { plan, replica }
    }

    #[test]
    fn only_a_complete_key_is_emitted_and_the_witness_must_reappear() {
        for replica in [None, Some(3)] {
            let mut cursor = Cursor::default();
            let first = key(3, replica);
            let last = key(9_000_000, replica);
            let page = cursor.split(vec![first, first, last, last], 3).unwrap();
            assert_eq!(page.keys, [first, first]);
            let token = cursor.accept(QueryRuntime, "17", page).unwrap().unwrap();
            assert!(cursor.drained_groups().is_none());
            assert!(cursor.bind(None, i64::MAX, &mut vec![]).is_err());
            assert!(cursor.bind(Some("other"), i64::MAX, &mut vec![]).is_err());
            assert!(Cursor::default().bind(Some(&token), i64::MAX, &mut vec![]).is_err());
            let mut parameters = vec![];
            cursor.bind(Some(&token), i64::MAX, &mut parameters).unwrap();
            assert_eq!(parameters[0], SqlParameter::Integer(last.plan));
            assert_eq!(parameters.len(), if replica.is_some() { 3 } else { 2 });
            assert!(cursor.split(vec![], 3).is_err());
            assert!(cursor.split(vec![first], 3).is_err());
            let page = cursor.split(vec![last, last], 3).unwrap();
            assert!(cursor.accept(QueryRuntime, "17", page).unwrap().is_none());
            assert_eq!(cursor.drained_groups().unwrap(), &replica.into_iter().collect::<BTreeSet<_>>());
            assert!(cursor.bind(Some(&token), i64::MAX, &mut vec![]).is_err());
        }
    }

    #[test]
    fn a_plan_can_span_replicas_but_a_single_replica_cannot_be_split() {
        let mut cursor = Cursor::default();
        let a = key(4, Some(1));
        let b = key(4, Some(7));
        assert!(cursor.split(vec![b, a], 1).is_err());
        assert_eq!(CollectionStop::from_error(&cursor.split(vec![a, a], 1).err().unwrap()), CollectionStop::RowLimit);
        let page = cursor.split(vec![a, b], 1).unwrap();
        assert_eq!(page.keys, [a]);
        cursor.accept(QueryRuntime, "9", page).unwrap();
        let page = cursor.split(vec![b], 1).unwrap();
        cursor.accept(QueryRuntime, "9", page).unwrap();
        assert_eq!(cursor.drained_groups(), Some(&BTreeSet::from([1, 7])));
    }
}
