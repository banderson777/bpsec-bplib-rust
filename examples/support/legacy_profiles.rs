// SPDX-License-Identifier: Apache-2.0
//! Narrow adapter for existing mission configuration files. No packet chooses a preset.
/// Detect conflicting legacy options before resolving generic node identities.
pub(super) fn selected() -> bool {
    ["RUST_BPNODE_ROVER_FLOW", "RUST_BPNODE_LUNAR_PAIR"]
        .iter()
        .any(|k| std::env::var_os(k).is_some())
}
/// Retain fail-closed selection for all pre-existing deployments.
pub(super) fn legacy_pair() -> std::io::Result<bpsec_bplib_rust::bpsec::LunarPair> {
    use bpsec_bplib_rust::bpsec::LunarPair;
    if let Some(flow) = std::env::var_os("RUST_BPNODE_ROVER_FLOW") {
        if std::env::var_os("RUST_BPNODE_LUNAR_PAIR").is_some()
            || std::env::var_os("RUST_BPNODE_LTP_ROLE").is_none()
        {
            return Err(std::io::Error::other("rover requires a dedicated LTP role"));
        }
        return LunarPair::rover(flow.to_str().unwrap_or_default()).map_err(std::io::Error::other);
    }
    match std::env::var("RUST_BPNODE_LUNAR_PAIR") {
        Err(std::env::VarError::NotPresent) => Ok(LunarPair::DEFAULT),
        Ok(value) => LunarPair::new(value.parse().map_err(std::io::Error::other)?)
            .map_err(std::io::Error::other),
        Err(error) => Err(std::io::Error::other(error)),
    }
}

/// Preserve the original relay restriction on the three named paths.
#[cfg(any(feature = "epp", feature = "ltp"))]
pub(super) fn validate_route(
    relay: Option<super::Ipn>,
    transit: bool,
    direct_neighbors: bool,
) -> std::io::Result<()> {
    if let Some(flow) = std::env::var_os("RUST_BPNODE_ROVER_FLOW") {
        let via = (flow == "suit").then_some(super::Ipn(20, 0));
        if relay != via || (transit && !direct_neighbors) {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
    }
    Ok(())
}
/// Retain the diagnostic consumed by the original scenario driver.
#[cfg(any(feature = "epp", feature = "ltp"))]
pub(super) fn log_selection(local: u64, source: u64, dest: u64) {
    if let Some(flow) = std::env::var_os("RUST_BPNODE_ROVER_FLOW") {
        eprintln!(
            "ROVER flow={} local={local} source={source} destination={dest}",
            flow.to_string_lossy()
        );
    }
}
