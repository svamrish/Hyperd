//! `hyperd` server library hosting [`registry`], the `rmcp` [`mcp`] server handler,
//! and the Streamable HTTP ([`http`]) transport with JWT bearer authentication.

pub mod audit;
pub mod http;
pub mod mcp;
pub mod registry;

pub use http::{HttpServerState, build_router};
pub use mcp::HyperdMcpServer;
pub use registry::{
    AdminSourceSummary, RegistryError, SourceStatus, SourceSummary, UnifiedRegistry,
};
