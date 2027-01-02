//! Borrow one held transport generation without taking login, cancellation or close ownership.
use super::*;
use culprit_protocol::CollectionStop;

pub struct SameConnection<'a, R> {
    reader: &'a mut R,
    generation: u64,
}
impl<'a, R: QueryRead> SameConnection<'a, R> {
    pub fn new(reader: &'a mut R, generation: u64) -> Result<Self> {
        if generation == 0 || reader.connection_generation() != Some(generation) {
            return Err(CollectionStop::SourceChanged.error());
        }
        Ok(Self { reader, generation })
    }
    fn check(&self) -> Result<()> {
        (self.reader.connection_generation() == Some(self.generation))
            .then_some(())
            .ok_or_else(|| CollectionStop::SourceChanged.error())
    }
}
impl<R: QueryRead> QueryRead for SameConnection<'_, R> {
    fn connection_generation(&self) -> Option<u64> {
        self.reader.connection_generation()
    }
    async fn read(&mut self, sql: &str, parameters: Vec<Value>, row_limit: usize) -> Result<Vec<Rec>> {
        self.check()?;
        let rows = self.reader.read(sql, parameters, row_limit).await?;
        self.check()?;
        Ok(rows)
    }
    async fn explain(&mut self, sql: &str) -> Result<Option<Rec>> {
        self.check()?;
        let row = self.reader.explain(sql).await?;
        self.check()?;
        Ok(row)
    }
    fn queries_left(&self) -> u32 {
        self.reader.queries_left()
    }
    fn lists_are_refused(&self) -> bool {
        self.reader.lists_are_refused()
    }
    async fn until_innodb_looks_again(&mut self) -> Result<bool> {
        self.check()?;
        self.reader.until_innodb_looks_again().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reads::testing::Read;
    #[test]
    fn late_generation_change_withholds_rows_consumes_work_and_never_opens_a_replacement() {
        crate::reads::testing::complete(async {
            let mut reader = Read::with(vec![Ok(vec![])]).with_native_phases().with_query_budget(1, 0);
            reader.change_generation_after = Some(1);
            {
                let mut held = SameConnection::new(&mut reader, 1).unwrap();
                assert_eq!(
                    CollectionStop::from_error(&held.read("SELECT exact_native_point", vec![], 1).await.err().unwrap()),
                    CollectionStop::SourceChanged
                );
                assert_eq!(
                    CollectionStop::from_error(
                        &held.read("SELECT forbidden_replacement", vec![], 1).await.err().unwrap()
                    ),
                    CollectionStop::SourceChanged
                );
            }
            assert_eq!(reader.queries.len(), 1);
            assert_eq!(reader.recorded_count(), 1);
        });
    }
    #[test]
    fn first_native_error_survives_transport_loss_and_unknown_transport_admits_no_work() {
        crate::reads::testing::complete(async {
            let mut reader = Read::with(vec![Err(CollectionStop::Cancelled.error())]);
            reader.change_generation_after = Some(1);
            {
                let mut held = SameConnection::new(&mut reader, 1).unwrap();
                assert_eq!(
                    CollectionStop::from_error(&held.read("SELECT original_error", vec![], 1).await.err().unwrap()),
                    CollectionStop::Cancelled
                );
            }
            assert_eq!(reader.queries.len(), 1);
            reader.generation = None;
            assert!(SameConnection::new(&mut reader, 1).is_err());
            assert_eq!(reader.queries.len(), 1);
        });
    }
}
