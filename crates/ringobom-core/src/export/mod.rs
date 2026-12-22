pub mod cyclonedx;
pub mod markdown;

use anyhow::Result;

use crate::model::Snapshot;

pub fn to_json_pretty(snapshot: &Snapshot) -> Result<String> {
    Ok(serde_json::to_string_pretty(snapshot)?)
}
