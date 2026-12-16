//! Transport primitives for the Rust DTN integration.

pub use bpsec_crypto as crypto;

pub mod bib;
pub mod bpsec;
pub mod bundle;
pub mod combined;
pub mod connection;
pub mod custody;
pub mod flight_ingress;
pub mod host_custody;
pub mod memory;
pub mod relay_store;
pub mod report_archive;
mod report_body;
pub mod status;
#[cfg(feature = "tcpcl")]
pub mod tcpcl;

#[cfg(feature = "stcp")]
mod stcp;
#[cfg(feature = "stcp")]
pub use stcp::{read_stcp_frame, read_stcp_frame_into, write_stcp_frame};

/// Experimental congestion signaling, excluded from minimal builds.
#[cfg(feature = "pause")]
pub mod pause;

#[cfg(feature = "tcpcl")]
pub mod tcpcl_tls;
