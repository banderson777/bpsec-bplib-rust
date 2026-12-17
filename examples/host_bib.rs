//! Run the native cFE BIB exchange task on a host without a cFE runtime.
#[path = "support/bib_exchange.rs"]
mod bib_exchange;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    bib_exchange::run(&std::env::var("RUST_BPSEC_BIB_ROLE")?)
}
