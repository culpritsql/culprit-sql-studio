//! Weighted activity samples are a separate measurement from query elapsed time.

use std::collections::BTreeMap;

use culprit_model::waits::{ActivityCategory, ActivityHistory, ActivityQuery, ActivityReport};

const MAX_ACTIVITY_QUERIES: usize = 12;

pub fn activity<'a>(
    history: &ActivityHistory,
    queries: impl Iterator<Item = (&'a str, &'a str)>,
    category_key: impl Fn(&str) -> &'static str,
    label: impl Fn(&str) -> String,
) -> ActivityReport {
    let mut period = history.period.clone();
    let mut categories = BTreeMap::<String, ActivityCategory>::new();
    let mut total = 0.0;
    let mut observations = 0.0;
    let names: BTreeMap<_, String> = queries
        .map(|(id, text)| {
            (
                id,
                text.split_whitespace()
                    .flat_map(|w| w.chars().chain(std::iter::once(' ')))
                    .take(200)
                    .collect::<String>()
                    .trim_end()
                    .into(),
            )
        })
        .collect();
    for event in history.events.iter().take(10_000) {
        if !event.weighted_observations.is_finite()
            || event.weighted_observations <= 0.0
            || !event.observations.is_finite()
            || event.observations <= 0.0
            || !(total + event.weighted_observations).is_finite()
            || !(observations + event.observations).is_finite()
        {
            period.partial = true;
            continue;
        }
        let key = category_key(&event.category);
        let category = categories.entry(key.into()).or_insert_with(|| ActivityCategory {
            key: key.into(),
            label: label(key),
            observations: 0.0,
            weighted_observations: 0.0,
            share: 0.0,
            events: vec![],
            queries: vec![],
        });
        category.observations += event.observations;
        category.weighted_observations += event.weighted_observations;
        category.events.push(event.clone());
        observations += event.observations;
        total += event.weighted_observations;
    }
    period.partial |= history.events.len() > 10_000;
    period.observations = observations;
    period.weighted_observations = total;
    let mut categories: Vec<_> = categories.into_values().collect();
    for category in &mut categories {
        category.share = category.weighted_observations / total;
        category.events.sort_by(|a, b| b.weighted_observations.total_cmp(&a.weighted_observations));
        let mut queries = BTreeMap::<String, ActivityQuery>::new();
        for event in &category.events {
            let Some(id) = &event.query_id else { continue };
            let query = queries.entry(id.clone()).or_insert_with(|| ActivityQuery {
                id: id.clone(),
                text: names.get(id.as_str()).cloned(),
                observations: 0.0,
                weighted_observations: 0.0,
                share_of_category: 0.0,
            });
            query.observations += event.observations;
            query.weighted_observations += event.weighted_observations;
        }
        category.queries = queries.into_values().collect();
        category.queries.sort_by(|a, b| b.weighted_observations.total_cmp(&a.weighted_observations));
        category.queries.truncate(MAX_ACTIVITY_QUERIES);
        for query in &mut category.queries {
            query.share_of_category = query.weighted_observations / category.weighted_observations;
        }
    }
    categories.sort_by(|a, b| b.weighted_observations.total_cmp(&a.weighted_observations));
    ActivityReport { period, categories }
}
