use std::collections::{BTreeSet, HashSet};
use std::ops::ControlFlow;

use sqlparser::ast::{
    Expr, ObjectName, Query, Select, SelectItem, Statement, TableFactor, Visit, Visitor,
};
use sqlparser::dialect::{
    Dialect, DuckDbDialect, GenericDialect, MsSqlDialect, MySqlDialect, PostgreSqlDialect,
    SQLiteDialect,
};
use sqlparser::parser::Parser;
use thiserror::Error;

use crate::auth::UserContext;
use crate::config::{SourceConfig, SqlDialect};
use crate::policy::rbac::{
    can_access_column, has_object_restrictions, is_object_allowed, match_db_object,
    normalize_object_name, user_allowed_object_names,
};

const FORBIDDEN_FUNC_PREFIXES: &[&str] = &[
    "read_",
    "parquet_",
    "iceberg_",
    "delta_",
    "sqlite_",
    "postgres_",
    "http_",
];

/// Errors produced by AST-based SQL guardrail and RBAC validation.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    #[error("Failed to parse SQL: {0}")]
    Parse(String),
    #[error("Only read-only SELECT queries are permitted: {0}")]
    NotReadOnly(String),
    #[error("External table function forbidden: {0}")]
    ForbiddenFunction(String),
    #[error("Access denied: {0}")]
    AccessDenied(String),
}

fn dialect_impl(dialect: SqlDialect) -> Box<dyn Dialect> {
    match dialect {
        SqlDialect::Generic => Box::new(GenericDialect {}),
        SqlDialect::Postgres => Box::new(PostgreSqlDialect {}),
        SqlDialect::Mysql => Box::new(MySqlDialect {}),
        SqlDialect::Mssql => Box::new(MsSqlDialect {}),
        SqlDialect::Sqlite => Box::new(SQLiteDialect {}),
        SqlDialect::Duckdb => Box::new(DuckDbDialect {}),
    }
}

/// Parse `sql` using the requested dialect, or try Postgres, Generic, MSSQL, and MySQL in order.
/// Always fails closed if parsing fails.
pub fn parse(sql: &str, dialect: Option<SqlDialect>) -> Result<Vec<Statement>, PolicyError> {
    if sql.trim().is_empty() {
        return Err(PolicyError::Parse("SQL query is empty.".to_owned()));
    }

    if let Some(d) = dialect {
        let impl_d = dialect_impl(d);
        return Parser::parse_sql(impl_d.as_ref(), sql)
            .map_err(|err| PolicyError::Parse(err.to_string()));
    }

    let fallbacks = [
        SqlDialect::Postgres,
        SqlDialect::Generic,
        SqlDialect::Mssql,
        SqlDialect::Mysql,
    ];
    let mut last_err = String::new();
    for d in fallbacks {
        let impl_d = dialect_impl(d);
        match Parser::parse_sql(impl_d.as_ref(), sql) {
            Ok(stmts) if !stmts.is_empty() => return Ok(stmts),
            Ok(_) => last_err = "SQL query produced no statements.".to_owned(),
            Err(err) => last_err = err.to_string(),
        }
    }
    Err(PolicyError::Parse(last_err))
}

fn object_name_to_normalized(name: &ObjectName) -> String {
    let parts: Vec<&str> = name
        .0
        .iter()
        .filter_map(|part| part.as_ident().map(|id| id.value.as_str()))
        .collect();
    normalize_object_name(&parts.join("."))
}

fn check_forbidden_func_name(name: &ObjectName) -> Option<String> {
    let normalized = object_name_to_normalized(name);
    let last = normalized
        .rsplit_once('.')
        .map_or(normalized.as_str(), |(_, tail)| tail);
    if FORBIDDEN_FUNC_PREFIXES
        .iter()
        .any(|prefix| last.starts_with(prefix) || normalized.starts_with(prefix))
    {
        Some(normalized)
    } else {
        None
    }
}

struct ReadOnlyValidator;

impl Visitor for ReadOnlyValidator {
    type Break = PolicyError;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        if !query.locks.is_empty() {
            return ControlFlow::Break(PolicyError::NotReadOnly(
                "Row-locking clauses (FOR UPDATE / FOR SHARE) are not permitted.".to_owned(),
            ));
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<Self::Break> {
        if select.into.is_some() {
            return ControlFlow::Break(PolicyError::NotReadOnly(
                "SELECT INTO is not permitted.".to_owned(),
            ));
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        if let Expr::Function(func) = expr
            && let Some(bad) = check_forbidden_func_name(&func.name)
        {
            return ControlFlow::Break(PolicyError::ForbiddenFunction(bad));
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, table_factor: &TableFactor) -> ControlFlow<Self::Break> {
        match table_factor {
            TableFactor::Table {
                name,
                args: Some(_),
                ..
            }
            | TableFactor::Function { name, .. } => {
                if let Some(bad) = check_forbidden_func_name(name) {
                    return ControlFlow::Break(PolicyError::ForbiddenFunction(bad));
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

/// Validate that `sql` is a single read-only `SELECT` query with no `SELECT INTO`,
/// locking clauses, or forbidden external table/scan functions.
pub fn validate_read_only(
    sql: &str,
    dialect: Option<SqlDialect>,
) -> Result<Statement, PolicyError> {
    let mut stmts = parse(sql, dialect)?;
    if stmts.len() != 1 {
        return Err(PolicyError::NotReadOnly(format!(
            "Expected exactly 1 statement, got {}.",
            stmts.len()
        )));
    }
    let stmt = stmts.remove(0);
    if !matches!(stmt, Statement::Query(_)) {
        return Err(PolicyError::NotReadOnly(
            "Non-SELECT statement rejected.".to_owned(),
        ));
    }

    let mut validator = ReadOnlyValidator;
    if let ControlFlow::Break(err) = stmt.visit(&mut validator) {
        return Err(err);
    }

    Ok(stmt)
}

struct ObjectCollector {
    cte_names: HashSet<String>,
    raw_tables: Vec<String>,
}

impl ObjectCollector {
    fn new() -> Self {
        Self {
            cte_names: HashSet::new(),
            raw_tables: Vec::new(),
        }
    }

    fn finish(self) -> Vec<String> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for name in self.raw_tables {
            if !name.is_empty() && !self.cte_names.contains(&name) && seen.insert(name.clone()) {
                out.push(name);
            }
        }
        out
    }
}

impl Visitor for ObjectCollector {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        if let Some(with) = &query.with {
            for cte in &with.cte_tables {
                let norm = normalize_object_name(&cte.alias.name.value);
                if !norm.is_empty() {
                    self.cte_names.insert(norm);
                }
            }
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, table_factor: &TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Table {
            name, args: None, ..
        } = table_factor
        {
            let norm = object_name_to_normalized(name);
            if !norm.is_empty() {
                self.raw_tables.push(norm);
            }
        }
        ControlFlow::Continue(())
    }
}

fn extract_objects_from_statements(stmts: &[Statement]) -> Vec<String> {
    let mut collector = ObjectCollector::new();
    for stmt in stmts {
        let _ = stmt.visit(&mut collector);
    }
    collector.finish()
}

/// Extract normalized table/view identifiers referenced in `FROM`/`JOIN` clauses, excluding CTEs
/// and table-valued functions.
pub fn extract_referenced_objects(
    sql: &str,
    dialect: Option<SqlDialect>,
) -> Result<Vec<String>, PolicyError> {
    let stmts = parse(sql, dialect)?;
    Ok(extract_objects_from_statements(&stmts))
}

fn validate_allowed_refs<S: AsRef<str>>(
    referenced: &[String],
    allowed_objects: &[S],
    source_id: &str,
) -> Result<(), PolicyError> {
    if allowed_objects.is_empty() {
        return Ok(());
    }
    let disallowed: Vec<&str> = referenced
        .iter()
        .filter(|obj| !is_object_allowed(obj, allowed_objects, None))
        .map(String::as_str)
        .collect();
    if !disallowed.is_empty() {
        let allowed_list: Vec<&str> = allowed_objects.iter().map(AsRef::as_ref).collect();
        return Err(PolicyError::AccessDenied(format!(
            "Query references disallowed database object(s) for source '{source_id}': {}. Allowed objects: {}",
            disallowed.join(", "),
            allowed_list.join(", ")
        )));
    }
    Ok(())
}

/// Reject `sql` if it references any object outside `allowed_objects`.
pub fn validate_sql_allowed_objects<S: AsRef<str>>(
    sql: &str,
    allowed_objects: &[S],
    source_id: &str,
    dialect: Option<SqlDialect>,
) -> Result<(), PolicyError> {
    if allowed_objects.is_empty() {
        return Ok(());
    }
    let referenced = extract_referenced_objects(sql, dialect)?;
    validate_allowed_refs(&referenced, allowed_objects, source_id)
}

struct ColumnUsageInspector {
    has_wildcard: bool,
    referenced_idents_lower: HashSet<String>,
}

impl ColumnUsageInspector {
    fn inspect(stmt: &Statement) -> Self {
        let mut inspector = Self {
            has_wildcard: false,
            referenced_idents_lower: HashSet::new(),
        };
        let _ = stmt.visit(&mut inspector);
        inspector
    }
}

impl Visitor for ColumnUsageInspector {
    type Break = ();

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<Self::Break> {
        for item in &select.projection {
            if matches!(
                item,
                SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(_, _)
            ) {
                self.has_wildcard = true;
            }
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        match expr {
            Expr::Identifier(ident) => {
                self.referenced_idents_lower
                    .insert(ident.value.to_lowercase());
            }
            Expr::CompoundIdentifier(parts) => {
                if let Some(last) = parts.last() {
                    self.referenced_idents_lower
                        .insert(last.value.to_lowercase());
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

/// Enforce read-only guardrails plus object- and column-level RBAC on `sql` for `user`.
pub fn validate_sql_for_user(
    sql: &str,
    source: &SourceConfig,
    user: &UserContext,
) -> Result<(), PolicyError> {
    let stmt = validate_read_only(sql, source.sql_dialect)?;

    if !has_object_restrictions(source) {
        return Ok(());
    }

    let allowed_objects = user_allowed_object_names(source, user);
    let referenced = extract_objects_from_statements(std::slice::from_ref(&stmt));

    if allowed_objects.is_empty() {
        if !referenced.is_empty() {
            return Err(PolicyError::AccessDenied(format!(
                "User '{}' has no permitted database objects on source '{}'.",
                user.user_id(),
                source.id
            )));
        }
        return Ok(());
    }

    validate_allowed_refs(&referenced, &allowed_objects, &source.id)?;

    let Some(db) = &source.db_schema else {
        return Ok(());
    };
    if db.objects.is_empty() {
        return Ok(());
    }

    let usage = ColumnUsageInspector::inspect(&stmt);
    for ref_name in &referenced {
        let Some(obj) = match_db_object(source, ref_name) else {
            continue;
        };
        if obj.columns.is_empty() {
            continue;
        }
        let disallowed_cols: Vec<&str> = obj
            .columns
            .iter()
            .filter(|col| !can_access_column(source, obj, col, user))
            .map(|col| col.name.as_str())
            .collect();
        if disallowed_cols.is_empty() {
            continue;
        }

        if usage.has_wildcard {
            return Err(PolicyError::AccessDenied(format!(
                "SELECT * is not permitted on '{}' for user '{}' because restricted column(s) exist. Select only permitted columns explicitly.",
                obj.name,
                user.user_id()
            )));
        }

        for col_name in disallowed_cols {
            if usage
                .referenced_idents_lower
                .contains(&col_name.to_lowercase())
            {
                return Err(PolicyError::AccessDenied(format!(
                    "User '{}' is not authorized to query column '{}.{}' on source '{}'.",
                    user.user_id(),
                    obj.name,
                    col_name,
                    source.id
                )));
            }
        }
    }

    Ok(())
}

/// Lowercase column names disallowed for `user` across all configured objects referenced in `sql`.
/// Intended for defense-in-depth column stripping on query results.
pub fn disallowed_columns_for_query(
    sql: &str,
    source: &SourceConfig,
    user: &UserContext,
) -> Result<BTreeSet<String>, PolicyError> {
    let mut disallowed = BTreeSet::new();
    let Some(db) = &source.db_schema else {
        return Ok(disallowed);
    };
    if db.objects.is_empty() {
        return Ok(disallowed);
    }

    let referenced = extract_referenced_objects(sql, source.sql_dialect)?;
    for ref_name in &referenced {
        let Some(obj) = match_db_object(source, ref_name) else {
            continue;
        };
        for col in &obj.columns {
            if !can_access_column(source, obj, col, user) {
                disallowed.insert(col.name.to_lowercase());
            }
        }
    }
    Ok(disallowed)
}
