//! Standalone C ABI for the Linux rover contact process.
#[path = "../../src/contact.rs"]
mod contact;
use contact::{Heads, Policy, Service};

/// Return updated byte accounting with a class index, -1 for idle or -2 for invalid input.
#[repr(C)]
pub struct Decision {
    state: Service,
    selected: i32,
}

/// Call once per dispatch with each queue head size in bytes. Carry the returned state forward.
#[no_mangle]
pub extern "C" fn contact_select(mut state: Service, heads: Heads, policy: Policy) -> Decision {
    let selected = match state.select(heads, policy) {
        Ok(Some(i)) => i as i32,
        Ok(None) => -1,
        Err(_) => -2,
    };
    Decision { state, selected }
}

/// Export the original entry point for callers built against the scenario ABI.
#[no_mangle]
pub extern "C" fn rover_select(state: Service, heads: Heads, policy: Policy) -> Decision {
    contact_select(state, heads, policy)
}
