// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

/// Entity type definitions.
pub mod entity;
/// Recognizer, analysis and anonymization results.
pub mod result;

pub use entity::EntityType;
pub use result::{AnalysisMetadata, AnalysisResult, AnonymizedResult, RecognizerResult, Token};
