//! Bounded scheduler discovery uses the same native interval owner as history capture.
use super::super::intervals;
use super::super::intervals::Position;
use crate::database_identity::acquisition::DatabaseAcquisition;
use crate::row::invalid_data;
use crate::session::SqlServerSession;
use culprit_model::Result;
use culprit_protocol::collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest};
use culprit_protocol::{CollectionStop, CollectionTarget, MAX_CURSOR_BYTES, NativeReadContext, SourcePartition};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    acquisition_owner: NativeReadContext,
    from: String,
    until: String,
    observed_at: String,
    after: Position,
}
impl Cursor {
    fn read(request: &IntervalDiscoveryRequest, owner: &NativeReadContext, now: &str) -> Result<Option<Self>> {
        let Some(token) = request.cursor.as_deref() else { return Ok(None) };
        let cursor: Self = serde_json::from_str(token).map_err(|_| invalid_data())?;
        let (from, until) = request.bounds()?;
        let observed = chrono::DateTime::parse_from_rfc3339(&cursor.observed_at).map_err(|_| invalid_data())?;
        let now = chrono::DateTime::parse_from_rfc3339(now).map_err(|_| invalid_data())?;
        let end = chrono::DateTime::parse_from_rfc3339(&cursor.after.end).map_err(|_| invalid_data())?;
        if !owner.matches_earlier_scope(&cursor.acquisition_owner) {
            return Err(CollectionStop::SourceChanged.error());
        }
        if cursor.from != from.to_rfc3339()
            || cursor.until != until.to_rfc3339()
            || !cursor.after.is_valid()
            || observed > now
            || end <= from
            || end > until
            || end > observed
        {
            return Err(invalid_data());
        }
        Ok(Some(cursor))
    }
    fn encode(&self) -> Result<String> {
        let token = serde_json::to_string(self).map_err(|_| invalid_data())?;
        if token.len() > MAX_CURSOR_BYTES {
            return Err(invalid_data());
        }
        Ok(token)
    }
}

pub async fn read<R: SqlServerSession>(
    reader: &mut R,
    host: &str,
    port: u16,
    request: &IntervalDiscoveryRequest,
) -> Result<IntervalDiscoveryPage> {
    request.validate()?;
    let acquisition = DatabaseAcquisition::read(reader, host, port).await?;
    acquisition.admit(reader).await?;
    let settings = super::settings(reader).await?;
    if settings.layout.edition != acquisition.edition() {
        return Err(CollectionStop::SourceChanged.error());
    }
    let owner = acquisition.owner()?;
    let CollectionTarget::Database(database) = acquisition.target() else { return Err(invalid_data()) };
    let (now, metadata_from) = intervals::clock(reader).await?;
    let cursor = Cursor::read(request, &owner, &now)?;
    let observed_at = cursor.as_ref().map_or_else(|| now.clone(), |cursor| cursor.observed_at.clone());
    let mut intervals =
        intervals::page(reader, request, &observed_at, cursor.as_ref().map(|cursor| &cursor.after)).await?;
    let next_cursor = if intervals.len() > request.limit as usize {
        intervals.truncate(request.limit as usize);
        let (from, until) = request.bounds()?;
        Some(
            Cursor {
                acquisition_owner: owner.clone(),
                from: from.to_rfc3339(),
                until: until.to_rfc3339(),
                observed_at: observed_at.clone(),
                after: Position::of(intervals.last().ok_or_else(invalid_data)?)?,
            }
            .encode()?,
        )
    } else {
        None
    };
    let page = IntervalDiscoveryPage {
        database,
        partition: SourcePartition::Target,
        source: crate::read_sources::query_store::QUERY_STORE.id.into(),
        observed_at,
        metadata_from,
        intervals,
        next_cursor,
    };
    if !page.matches_request(request) {
        return Err(invalid_data());
    }
    let after = acquisition.recheck(reader, host, port).await?;
    acquisition.completed(&after)?;
    Ok(page)
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_protocol::CollectionBudget;
    fn request() -> IntervalDiscoveryRequest {
        IntervalDiscoveryRequest {
            from: "2026-11-10T06:30:00Z".into(),
            until: "2026-11-10T08:00:00Z".into(),
            cursor: None,
            limit: 1,
            budget: CollectionBudget::default(),
        }
    }
    #[test]
    fn cursors_bind_the_observed_native_owner_window_and_fixed_discovery_time() {
        let request = request();
        let (from, until) = request.bounds().unwrap();
        let (local, _) = crate::authority::fixture::local();
        let initial = NativeReadContext {
            observed_from: "2026-11-10T08:00:58Z".into(),
            observed_until: "2026-11-10T08:00:59Z".into(),
            ..local
        };
        let owner = NativeReadContext {
            observed_from: "2026-11-10T08:01:58Z".into(),
            observed_until: "2026-11-10T08:01:59Z".into(),
            ..initial.clone()
        };
        let cursor = Cursor {
            acquisition_owner: initial.clone(),
            from: from.to_rfc3339(),
            until: until.to_rfc3339(),
            observed_at: "2026-11-10T08:01:00Z".into(),
            after: Position { end: "2026-11-10T07:00:00Z".into(), id: 17 },
        };
        let mut request = request;
        request.cursor = Some(cursor.encode().unwrap());
        assert!(Cursor::read(&request, &owner, "2026-11-10T08:02:00Z").unwrap().is_some());
        assert_eq!(
            CollectionStop::from_error(&Cursor::read(&request, &initial, "2026-11-10T08:02:00Z").err().unwrap()),
            CollectionStop::SourceChanged,
            "a second acquisition cannot start before the first completes"
        );
        let mut changed = owner.clone();
        let SourcePartition::InstanceLocal { epoch, .. } = &mut changed.partition else { panic!("qualified owner") };
        *epoch = Some("another-native-epoch".into());
        assert_eq!(
            CollectionStop::from_error(&Cursor::read(&request, &changed, "2026-11-10T08:02:00Z").err().unwrap()),
            CollectionStop::SourceChanged
        );
        request.until = "2026-11-10T09:00:00Z".into();
        assert!(Cursor::read(&request, &owner, "2026-11-10T08:02:00Z").is_err());
        request.until = "2026-11-10T08:00:00Z".into();
        assert!(Cursor::read(&request, &owner, "2026-11-10T08:00:00Z").is_err());
        request.cursor = Some("x".repeat(MAX_CURSOR_BYTES + 1));
        assert!(request.validate().is_err());
        request.cursor = Some("{}".into());
        assert!(Cursor::read(&request, &owner, "2026-11-10T08:02:00Z").is_err());
    }
}
