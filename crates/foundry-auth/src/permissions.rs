//! Reusable application-defined permission registry and preset validator.
//!
//! Single-owner model only (no enterprise RBAC, organizations, or teams).
//! Fail-closed: unknown scopes and privilege escalations are always rejected.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::AuthError;

/// Risk classification for a scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeAccess {
    Read,
    Write,
    Destructive,
}

/// Authoritative server-side definition of a single scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeDefinition {
    pub id: String,
    pub title: String,
    pub description: String,
    pub category: String,
    pub access: ScopeAccess,
    #[serde(default)]
    pub requires: Vec<String>,
}

/// Application-defined permission preset (e.g., `read-only`, `standard`, `full`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionPreset {
    pub id: String,
    pub title: String,
    pub description: String,
    pub scopes: Vec<String>,
}

/// Authoritative registry enforcing valid scopes, dependencies, and safe subset reduction.
#[derive(Debug, Clone, Default)]
pub struct PermissionRegistry {
    scopes: BTreeMap<String, ScopeDefinition>,
    presets: BTreeMap<String, PermissionPreset>,
}

impl PermissionRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_scope(&mut self, def: ScopeDefinition) {
        self.scopes.insert(def.id.clone(), def);
    }

    pub fn register_preset(&mut self, preset: PermissionPreset) {
        self.presets.insert(preset.id.clone(), preset);
    }

    #[must_use]
    pub fn scopes(&self) -> Vec<&ScopeDefinition> {
        self.scopes.values().collect()
    }

    #[must_use]
    pub fn presets(&self) -> Vec<&PermissionPreset> {
        self.presets.values().collect()
    }

    #[must_use]
    pub fn get_scope(&self, id: &str) -> Option<&ScopeDefinition> {
        self.scopes.get(id)
    }

    /// Resolves a preset ID to its authoritative scope list.
    ///
    /// # Errors
    /// [`AuthError::Config`] if the preset is unknown.
    pub fn resolve_preset(&self, preset_id: &str) -> Result<Vec<String>, AuthError> {
        let Some(p) = self.presets.get(preset_id) else {
            return Err(AuthError::Config(format!(
                "unknown permission preset: {preset_id}"
            )));
        };
        self.validate_requested(&p.scopes)
    }

    /// Validates that every requested scope exists and satisfies declared dependencies.
    ///
    /// # Errors
    /// [`AuthError::Config`] on unknown scope or missing dependency.
    pub fn validate_requested(&self, requested: &[String]) -> Result<Vec<String>, AuthError> {
        let mut out = BTreeSet::new();
        for s in requested {
            let trimmed = s.trim();
            if !self.scopes.contains_key(trimmed) {
                return Err(AuthError::Config(format!("unknown scope: {trimmed}")));
            }
            out.insert(trimmed.to_owned());
        }
        for s in &out {
            if let Some(def) = self.scopes.get(s) {
                for req in &def.requires {
                    if !out.contains(req) {
                        return Err(AuthError::Config(format!(
                            "scope '{s}' requires dependency '{req}'"
                        )));
                    }
                }
            }
        }
        Ok(out.into_iter().collect())
    }

    /// Ensures `granted` is a valid non-escalating subset of `requested`.
    ///
    /// # Errors
    /// [`AuthError::Config`] if any granted scope was not requested or violates dependencies.
    pub fn validate_reduction(
        &self,
        requested: &[String],
        granted: &[String],
    ) -> Result<Vec<String>, AuthError> {
        let req_set: BTreeSet<&str> = requested.iter().map(String::as_str).collect();
        let validated = self.validate_requested(granted)?;
        for s in &validated {
            if !req_set.contains(s.as_str()) {
                return Err(AuthError::Config(format!(
                    "cannot grant unrequested scope: {s}"
                )));
            }
        }
        Ok(validated)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_rejects_unknown_escalation_and_missing_deps() {
        let mut reg = PermissionRegistry::new();
        reg.register_scope(ScopeDefinition {
            id: "tasks:read".into(),
            title: "Read tasks".into(),
            description: "View tasks and history".into(),
            category: "tasks".into(),
            access: ScopeAccess::Read,
            requires: vec![],
        });
        reg.register_scope(ScopeDefinition {
            id: "tasks:write".into(),
            title: "Modify tasks".into(),
            description: "Create, edit, complete, and delete tasks".into(),
            category: "tasks".into(),
            access: ScopeAccess::Destructive,
            requires: vec!["tasks:read".into()],
        });
        reg.register_preset(PermissionPreset {
            id: "standard".into(),
            title: "Standard".into(),
            description: "Read and modify tasks".into(),
            scopes: vec!["tasks:read".into(), "tasks:write".into()],
        });

        assert!(reg.validate_requested(&["bogus:all".into()]).is_err());
        assert!(reg.validate_requested(&["tasks:write".into()]).is_err());
        let std_scopes = reg.resolve_preset("standard").unwrap();
        assert_eq!(std_scopes, vec!["tasks:read", "tasks:write"]);

        // Valid reduction
        let reduced = reg
            .validate_reduction(&std_scopes, &["tasks:read".into()])
            .unwrap();
        assert_eq!(reduced, vec!["tasks:read"]);

        // Escalation rejected
        assert!(
            reg.validate_reduction(&["tasks:read".into()], &["tasks:write".into()])
                .is_err()
        );
    }
}
