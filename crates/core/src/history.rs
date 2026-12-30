use crate::{CookieKey, CoreError, Label, Observation, ReasonCode, SCHEMA_VERSION};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleStage {
    Login,
    Refresh,
    Logout,
}

/// One event within a flow. No user or session identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LifecycleEvent {
    pub stage: LifecycleStage,
    pub observation: Observation,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub schema_version: u32,
    /// Identifies collection conditions, including adapter and evidence level.
    pub scope: Label,
    pub policy_version: Option<u32>,
    pub observations: Vec<Observation>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Added,
    Unobserved,
    Weakened,
    Strengthened,
    AttributeChanged,
    NewViolation,
    ContinuingViolation,
    ResolvedViolation,
    Unknown(ReasonCode),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Difference {
    pub key: CookieKey,
    pub change: Change,
}

impl Snapshot {
    /// Check prerequisites for comparing policy results before matching keys.
    pub fn comparison_blocker(&self, next: &Self) -> Result<Option<ReasonCode>, CoreError> {
        for version in [self.schema_version, next.schema_version] {
            if version != SCHEMA_VERSION {
                return Err(CoreError::UnsupportedSchema { version });
            }
        }
        Ok(if self.scope != next.scope {
            Some(ReasonCode::ObservationScopeChanged)
        } else if self.policy_version != next.policy_version {
            Some(ReasonCode::PolicyChanged)
        } else {
            None
        })
    }
}
