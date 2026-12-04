// Copyright 2026 Censgate LLC.
// Licensed under the Apache License, Version 2.0. See the LICENSE file
// in the project root for license information.

use crate::types::{EntityType, RecognizerResult};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Policy for PII detection and anonymization
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    /// Unique policy identifier.
    pub id: String,
    /// Machine-readable policy name.
    pub name: String,
    /// Human-readable policy name.
    pub display_name: String,
    /// Organization that owns the policy.
    pub organization_id: String,
    /// Lifecycle status; only active policies apply.
    pub status: PolicyStatus,
    /// Ordering among policies; higher values win.
    pub priority: u32,
    /// Free-text description.
    pub description: String,
    /// Conditions that must hold for the policy to apply.
    pub conditions: Vec<PolicyCondition>,
    /// Per-pattern detection and anonymization rules.
    pub pattern_rules: Vec<PatternRule>,
    /// Defaults for redaction.
    pub redaction_config: RedactionConfig,
    /// Actions taken when the policy applies.
    pub actions: PolicyActions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
/// Lifecycle status of a [`Policy`].
pub enum PolicyStatus {
    /// The policy is in force.
    Active,
    /// The policy is disabled.
    Inactive,
    /// The policy is being edited and not in force.
    Draft,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// A condition on request context that gates a [`Policy`].
pub struct PolicyCondition {
    /// Context field the condition reads.
    pub field: String,
    /// Comparison applied to the field.
    pub operator: ConditionOperator,
    /// Value the field is compared with.
    pub value: serde_json::Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
/// Comparison used by a [`PolicyCondition`].
pub enum ConditionOperator {
    /// Field equals the value.
    Equals,
    /// Field differs from the value.
    NotEquals,
    /// Field contains the value.
    Contains,
    /// Field does not contain the value.
    NotContains,
    /// Field is greater than the value.
    GreaterThan,
    /// Field is less than the value.
    LessThan,
    /// Field matches the value as a regular expression.
    Regex,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Detection and anonymization rule for one pattern.
pub struct PatternRule {
    /// Identifier of the pattern, usually an entity type name.
    pub pattern_id: String,
    /// Human-readable rule name.
    pub name: String,
    /// Whether the rule is active.
    pub enabled: bool,
    /// Redaction mode for matches of this pattern.
    pub mode: String,
    /// Anonymization strategy name (for example `replace`, `mask`, `hash`).
    pub strategy: String,
    /// Minimum confidence score for a match to count.
    pub confidence: f32,
    /// Replacement text used by the `replace` strategy.
    pub replacement: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Policy-wide redaction defaults.
pub struct RedactionConfig {
    /// Redaction mode used when a rule sets none.
    pub default_mode: String,
    /// Entity categories the policy covers.
    pub enabled_categories: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Actions a [`Policy`] takes when it applies.
pub struct PolicyActions {
    /// Action name.
    pub action: String,
    /// Request fields to redact.
    pub redact_fields: Vec<String>,
}

impl Policy {
    /// Apply policy to filter and modify recognizer results
    pub fn apply(&self, results: Vec<RecognizerResult>) -> Vec<RecognizerResult> {
        if self.status != PolicyStatus::Active {
            return results;
        }

        // Create a lookup map for pattern rules
        let mut rule_map: HashMap<String, &PatternRule> = HashMap::new();
        for rule in &self.pattern_rules {
            if rule.enabled {
                rule_map.insert(rule.pattern_id.clone(), rule);
            }
        }

        // Filter and adjust results based on policy
        results
            .into_iter()
            .filter_map(|mut result| {
                let entity_id = result.entity_type.as_str();

                // Check if this entity type has a rule
                if let Some(rule) = rule_map.get(entity_id) {
                    // Apply confidence threshold
                    if result.score >= rule.confidence {
                        // Update score based on policy
                        result.score = result.score.max(rule.confidence);
                        Some(result)
                    } else {
                        None
                    }
                } else {
                    // No specific rule, keep result if above general threshold
                    Some(result)
                }
            })
            .collect()
    }

    /// Get entity types that should be detected based on policy
    pub fn enabled_entity_types(&self) -> Vec<EntityType> {
        self.pattern_rules
            .iter()
            .filter(|rule| rule.enabled)
            .map(|rule| {
                // Parse entity type from pattern_id
                EntityType::from(rule.pattern_id.clone())
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_policy_apply() {
        let policy = Policy {
            id: "test".to_string(),
            name: "test".to_string(),
            display_name: "Test Policy".to_string(),
            organization_id: "org1".to_string(),
            status: PolicyStatus::Active,
            priority: 100,
            description: "Test policy".to_string(),
            conditions: vec![],
            pattern_rules: vec![PatternRule {
                pattern_id: "EMAIL_ADDRESS".to_string(),
                name: "email".to_string(),
                enabled: true,
                mode: "replace".to_string(),
                strategy: "semantic".to_string(),
                confidence: 0.8,
                replacement: "[EMAIL]".to_string(),
            }],
            redaction_config: RedactionConfig {
                default_mode: "replace".to_string(),
                enabled_categories: vec!["contact_info".to_string()],
            },
            actions: PolicyActions {
                action: "redact".to_string(),
                redact_fields: vec!["content".to_string()],
            },
        };

        let results = vec![
            RecognizerResult::new(EntityType::EmailAddress, 0, 10, 0.9, "test"),
            RecognizerResult::new(EntityType::EmailAddress, 10, 20, 0.7, "test"),
        ];

        let filtered = policy.apply(results);

        // Only the result with score >= 0.8 should remain
        assert_eq!(filtered.len(), 1);
        assert!(filtered[0].score >= 0.8);
    }

    #[test]
    fn test_inactive_policy() {
        let policy = Policy {
            id: "test".to_string(),
            name: "test".to_string(),
            display_name: "Test Policy".to_string(),
            organization_id: "org1".to_string(),
            status: PolicyStatus::Inactive,
            priority: 100,
            description: "Test policy".to_string(),
            conditions: vec![],
            pattern_rules: vec![],
            redaction_config: RedactionConfig {
                default_mode: "replace".to_string(),
                enabled_categories: vec![],
            },
            actions: PolicyActions {
                action: "redact".to_string(),
                redact_fields: vec![],
            },
        };

        let results = vec![RecognizerResult::new(
            EntityType::EmailAddress,
            0,
            10,
            0.9,
            "test",
        )];

        let filtered = policy.apply(results.clone());

        // Inactive policy should not filter
        assert_eq!(filtered.len(), results.len());
    }
}
