use std::collections::BTreeSet;

use crate::auth::UserContext;
use crate::config::TablePolicy;

/// Row-level security filter resolved for a specific caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowFilter {
    /// No row filter configured.
    None,
    /// Filter configured but the caller lacks the claim: return zero rows (fail closed).
    DenyAll,
    /// Only rows where `column = value`.
    Equals { column: String, value: String },
}

/// Columns to redact for `user`. If the user holds multiple roles, the most permissive role
/// wins (intersection of masked sets; roles absent from the map mask nothing).
pub fn resolve_masked_columns(policy: &TablePolicy, user: &UserContext) -> BTreeSet<String> {
    if policy.masked_columns.is_empty() || user.roles().is_empty() {
        return BTreeSet::new();
    }
    let mut sets = user.roles().iter().map(|role| {
        policy
            .masked_columns
            .get(role)
            .map(|cols| cols.iter().cloned().collect::<BTreeSet<_>>())
            .unwrap_or_default()
    });
    let Some(first) = sets.next() else {
        return BTreeSet::new();
    };
    sets.fold(first, |acc, set| acc.intersection(&set).cloned().collect())
}

/// Resolve the row filter for `user`, failing closed when the required claim is missing.
pub fn resolve_row_filter(policy: &TablePolicy, user: &UserContext) -> RowFilter {
    match (&policy.row_filter_column, &policy.row_filter_claim) {
        (Some(column), Some(claim)) => match user.get_claim(claim) {
            Some(value) => RowFilter::Equals {
                column: column.clone(),
                value: value.to_owned(),
            },
            None => RowFilter::DenyAll,
        },
        _ => RowFilter::None,
    }
}
