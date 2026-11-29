// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

//! REST API server for the Redact PII detection and anonymization engine.

#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::dbg_macro
)]

/// HTTP request handlers.
pub mod handlers;
/// Request and response bodies.
pub mod models;
/// Router construction.
pub mod routes;
/// Server startup and configuration.
pub mod server;

pub use server::ApiServer;
