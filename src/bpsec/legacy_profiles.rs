// SPDX-License-Identifier: Apache-2.0
//! Compatibility presets for previous flight experiments.
use super::EndpointPair;

/// Source-compatible name for existing callers. New deployments use EndpointPair.
pub type LunarPair = EndpointPair;

impl EndpointPair {
    /// Resolve the original one-based four-pair configuration.
    pub fn new(pair: u8) -> Result<Self, &'static str> {
        if !(1..=4).contains(&pair) {
            return Err("lunar pair must be 1 through 4");
        }
        Self::nodes(9 + u32::from(pair), 49 + u32::from(pair))
    }

    /// Resolve a legacy flow name only from the local application configuration.
    pub fn rover(flow: &str) -> Result<Self, &'static str> {
        match flow {
            "science" => Self::nodes(20, 50),
            "command" => Self::nodes(50, 20),
            "suit" => Self::nodes(10, 40),
            _ => Err("unknown rover flow"),
        }
    }
}

/// Preserve the historical source allowlist for workers without an explicit profile.
pub(super) fn allowed_source(source: super::Ipn) -> bool {
    matches!(source.0, 10..=13 | 20 | 50) && source.1 == 1
}
