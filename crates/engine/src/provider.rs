use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use datafusion::arrow::datatypes::{DataType, Field, Schema, SchemaRef};
use datafusion::catalog::Session;
use datafusion::common::{DFSchema, DataFusionError, Result as DfResult, ScalarValue};
use datafusion::datasource::{TableProvider, TableType};
use datafusion::logical_expr::{Expr, TableProviderFilterPushDown, cast, col, lit};
use datafusion::physical_expr::expressions::{Column as PhysColumn, Literal as PhysLiteral};
use datafusion::physical_plan::empty::EmptyExec;
use datafusion::physical_plan::filter::FilterExec;
use datafusion::physical_plan::projection::ProjectionExec;
use datafusion::physical_plan::{ExecutionPlan, PhysicalExpr};
use hyperd_core::auth::UserContext;
use hyperd_core::config::TablePolicy;
use hyperd_core::policy::{RowFilter, resolve_masked_columns, resolve_row_filter};

/// DataFusion [`TableProvider`] wrapper enforcing column projection, fail-closed row-level
/// security (native-type pushdown + defense-in-depth `FilterExec`), and role-based column
/// redaction (skipping inner I/O for masked columns).
pub struct GovernedTableProvider {
    inner: Arc<dyn TableProvider>,
    exposed_schema: SchemaRef,
    /// Mapping from exposed column index -> inner schema column index.
    exposed_to_inner: Vec<usize>,
    /// Exposed column indices that must be replaced with `redaction_value`.
    masked_exposed_indices: BTreeSet<usize>,
    /// Resolved row-level security filter for the current caller.
    row_filter: RowFilter,
    /// Inner schema index of `row_filter_column`, if present in inner schema.
    row_filter_inner_idx: Option<usize>,
    redaction_value: String,
}

impl fmt::Debug for GovernedTableProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GovernedTableProvider")
            .field("exposed_columns", &self.exposed_schema.fields().len())
            .field("masked_count", &self.masked_exposed_indices.len())
            .field("row_filter", &self.row_filter)
            .finish()
    }
}

impl GovernedTableProvider {
    /// Wrap `inner` with governance policies for `user`.
    ///
    /// - `allowed_columns`: if `Some`, only columns in this set (case-insensitive) are exposed.
    /// - `policy`: optional row-level security and role-based column redaction rules.
    pub fn new(
        inner: Arc<dyn TableProvider>,
        user: &UserContext,
        policy: Option<&TablePolicy>,
        allowed_columns: Option<&BTreeSet<String>>,
        redaction_value: impl Into<String>,
    ) -> Self {
        let inner_schema = inner.schema();
        let allowed_lower: Option<BTreeSet<String>> =
            allowed_columns.map(|set| set.iter().map(|c| c.to_lowercase()).collect());

        let masked_lower: BTreeSet<String> = policy
            .map(|p| {
                resolve_masked_columns(p, user)
                    .into_iter()
                    .map(|c| c.to_lowercase())
                    .collect()
            })
            .unwrap_or_default();

        let row_filter = policy
            .map(|p| resolve_row_filter(p, user))
            .unwrap_or(RowFilter::None);

        let row_filter_inner_idx = match &row_filter {
            RowFilter::Equals { column, .. } => inner_schema
                .fields()
                .iter()
                .position(|f| f.name().eq_ignore_ascii_case(column)),
            RowFilter::DenyAll | RowFilter::None => None,
        };

        let mut exposed_fields = Vec::new();
        let mut exposed_to_inner = Vec::new();
        let mut masked_exposed_indices = BTreeSet::new();

        for (inner_idx, field) in inner_schema.fields().iter().enumerate() {
            let name_lower = field.name().to_lowercase();
            if let Some(allowed) = &allowed_lower
                && !allowed.contains(&name_lower)
            {
                continue;
            }
            let exposed_idx = exposed_fields.len();
            exposed_to_inner.push(inner_idx);
            if masked_lower.contains(&name_lower) {
                masked_exposed_indices.insert(exposed_idx);
                exposed_fields.push(Arc::new(Field::new(field.name(), DataType::Utf8, true)));
            } else {
                exposed_fields.push(Arc::clone(field));
            }
        }

        let exposed_schema = Arc::new(Schema::new(exposed_fields));

        Self {
            inner,
            exposed_schema,
            exposed_to_inner,
            masked_exposed_indices,
            row_filter,
            row_filter_inner_idx,
            redaction_value: redaction_value.into(),
        }
    }

    /// Build the RLS logical expression using native column types whenever possible so Parquet
    /// row-group statistics and SQL indexes can prune data without a `CAST(col AS Utf8)` wrapper.
    fn build_rls_logical_expr(&self) -> Option<Expr> {
        let RowFilter::Equals { value, .. } = &self.row_filter else {
            return None;
        };
        let inner_idx = self.row_filter_inner_idx?;
        let inner_schema = self.inner.schema();
        let field = inner_schema.field(inner_idx);
        let col_expr = col(datafusion::common::Column::new_unqualified(field.name()));

        if let Some(native_scalar) = parse_native_scalar(field.data_type(), value) {
            return Some(col_expr.eq(lit(native_scalar)));
        }

        let lhs = match field.data_type() {
            DataType::Utf8 | DataType::LargeUtf8 | DataType::Utf8View => col_expr,
            _ => cast(col_expr, DataType::Utf8),
        };
        Some(lhs.eq(lit(value.clone())))
    }
}

fn parse_native_scalar(dt: &DataType, raw: &str) -> Option<ScalarValue> {
    let trimmed = raw.trim();
    match dt {
        DataType::Int8 => trimmed
            .parse::<i8>()
            .ok()
            .map(|v| ScalarValue::Int8(Some(v))),
        DataType::Int16 => trimmed
            .parse::<i16>()
            .ok()
            .map(|v| ScalarValue::Int16(Some(v))),
        DataType::Int32 => trimmed
            .parse::<i32>()
            .ok()
            .map(|v| ScalarValue::Int32(Some(v))),
        DataType::Int64 => trimmed
            .parse::<i64>()
            .ok()
            .map(|v| ScalarValue::Int64(Some(v))),
        DataType::UInt8 => trimmed
            .parse::<u8>()
            .ok()
            .map(|v| ScalarValue::UInt8(Some(v))),
        DataType::UInt16 => trimmed
            .parse::<u16>()
            .ok()
            .map(|v| ScalarValue::UInt16(Some(v))),
        DataType::UInt32 => trimmed
            .parse::<u32>()
            .ok()
            .map(|v| ScalarValue::UInt32(Some(v))),
        DataType::UInt64 => trimmed
            .parse::<u64>()
            .ok()
            .map(|v| ScalarValue::UInt64(Some(v))),
        DataType::Boolean => trimmed
            .parse::<bool>()
            .ok()
            .map(|v| ScalarValue::Boolean(Some(v))),
        DataType::Utf8 => Some(ScalarValue::Utf8(Some(raw.to_owned()))),
        DataType::LargeUtf8 => Some(ScalarValue::LargeUtf8(Some(raw.to_owned()))),
        DataType::Utf8View => Some(ScalarValue::Utf8View(Some(raw.to_owned()))),
        _ => None,
    }
}

#[async_trait]
impl TableProvider for GovernedTableProvider {
    fn schema(&self) -> SchemaRef {
        Arc::clone(&self.exposed_schema)
    }

    fn table_type(&self) -> TableType {
        self.inner.table_type()
    }

    fn supports_filters_pushdown(
        &self,
        filters: &[&Expr],
    ) -> DfResult<Vec<TableProviderFilterPushDown>> {
        // Conservative: mark user filters as Inexact so DataFusion always keeps its FilterExec
        // above masked columns and RLS boundaries.
        Ok(vec![TableProviderFilterPushDown::Inexact; filters.len()])
    }

    async fn scan(
        &self,
        state: &dyn Session,
        projection: Option<&[usize]>,
        filters: &[Expr],
        limit: Option<usize>,
    ) -> DfResult<Arc<dyn ExecutionPlan>> {
        let requested_exposed: Vec<usize> = match projection {
            Some(indices) => indices.to_vec(),
            None => (0..self.exposed_schema.fields().len()).collect(),
        };

        let projected_exposed_schema = Arc::new(self.exposed_schema.project(&requested_exposed)?);

        // Fail-closed RLS: return 0 rows without touching the underlying source.
        if matches!(self.row_filter, RowFilter::DenyAll) {
            return Ok(Arc::new(EmptyExec::new(projected_exposed_schema)));
        }

        // Determine which inner columns are actually required:
        // skip masked columns (they are emitted as constant PhysLiterals) + include RLS column.
        let mut inner_needed: Vec<usize> = Vec::new();
        for &exp_idx in &requested_exposed {
            if self.masked_exposed_indices.contains(&exp_idx) {
                continue;
            }
            let inner_idx = self.exposed_to_inner[exp_idx];
            if !inner_needed.contains(&inner_idx) {
                inner_needed.push(inner_idx);
            }
        }
        if let Some(rls_idx) = self.row_filter_inner_idx
            && !inner_needed.contains(&rls_idx)
        {
            inner_needed.push(rls_idx);
        }
        // DataFusion providers may require at least 1 column when projection is empty
        // (e.g. COUNT(*) or queries selecting only masked columns).
        if inner_needed.is_empty() && !self.inner.schema().fields().is_empty() {
            inner_needed.push(0);
        }

        // Build pushdown filter list containing native-typed RLS predicate if applicable.
        let rls_expr = self.build_rls_logical_expr();
        let rls_is_exact = match rls_expr.as_ref() {
            Some(rls) => matches!(
                self.inner.supports_filters_pushdown(&[rls])?.first(),
                Some(TableProviderFilterPushDown::Exact)
            ),
            None => true,
        };

        let mut inner_filters = Vec::new();
        if let Some(ref rls) = rls_expr {
            inner_filters.push(rls.clone());
        }
        // Pass through user filters only if no masked column is referenced.
        let masked_names: BTreeSet<String> = self
            .masked_exposed_indices
            .iter()
            .map(|&i| self.exposed_schema.field(i).name().to_lowercase())
            .collect();
        for f in filters {
            let touches_masked = f
                .column_refs()
                .iter()
                .any(|c| masked_names.contains(&c.name().to_lowercase()));
            if !touches_masked {
                inner_filters.push(f.clone());
            }
        }

        // Push limit down when no in-process RLS FilterExec is required.
        let inner_limit = if rls_is_exact { limit } else { None };
        let mut plan = self
            .inner
            .scan(
                state,
                Some(inner_needed.as_slice()),
                &inner_filters,
                inner_limit,
            )
            .await?;

        // Defense-in-depth: if RLS predicate is active and inner provider doesn't guarantee Exact
        // pushdown, enforce it via FilterExec before projection/masking.
        if let Some(ref rls) = rls_expr
            && !rls_is_exact
        {
            let df_schema = DFSchema::try_from(plan.schema())?;
            let phys_pred = state.create_physical_expr(rls.clone(), &df_schema)?;
            plan = Arc::new(FilterExec::try_new(phys_pred, plan)?);
        }

        // Final projection + role-based column masking.
        let plan_schema = plan.schema();
        let mut proj_exprs: Vec<(Arc<dyn PhysicalExpr>, String)> =
            Vec::with_capacity(requested_exposed.len());
        for &exp_idx in &requested_exposed {
            let field = self.exposed_schema.field(exp_idx);
            if self.masked_exposed_indices.contains(&exp_idx) {
                let lit_expr: Arc<dyn PhysicalExpr> = Arc::new(PhysLiteral::new(
                    ScalarValue::Utf8(Some(self.redaction_value.clone())),
                ));
                proj_exprs.push((lit_expr, field.name().clone()));
            } else {
                let inner_idx = self.exposed_to_inner[exp_idx];
                let pos = inner_needed
                    .iter()
                    .position(|&idx| idx == inner_idx)
                    .ok_or_else(|| {
                        DataFusionError::Internal(format!(
                            "Missing inner column {} in scan projection",
                            field.name()
                        ))
                    })?;
                let col_name = plan_schema.field(pos).name();
                let col_expr: Arc<dyn PhysicalExpr> = Arc::new(PhysColumn::new(col_name, pos));
                proj_exprs.push((col_expr, field.name().clone()));
            }
        }

        let projected: Arc<dyn ExecutionPlan> =
            Arc::new(ProjectionExec::try_new(proj_exprs, plan)?);
        Ok(projected)
    }
}
