//! Standalone C ABI for the Linux rover contact process.
#[path = "../../src/contact.rs"]
mod contact;
use contact::{Heads, Policy, Service};

#[repr(C)]
pub struct Decision {
    state: Service,
    selected: i32,
}

#[no_mangle]
pub extern "C" fn rover_select(mut state: Service, heads: Heads, policy: Policy) -> Decision {
    let selected = match state.select(heads, policy) {
        Ok(Some(i)) => i as i32,
        Ok(None) => -1,
        Err(_) => -2,
    };
    Decision { state, selected }
}
