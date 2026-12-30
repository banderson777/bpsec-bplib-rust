// SPDX-License-Identifier: Apache-2.0
//! Startup-only SPP contact bindings for cFE Contacts bits 0 and 1.
use bpsec_bplib_rust::spp::Channel;
use std::{io, net::SocketAddrV4, sync::OnceLock};

// Represent one managed SPP contact table entry.
#[derive(Clone, Copy, Debug)]
struct Row {
    local: SocketAddrV4,
    peer: SocketAddrV4,
    channel: Channel,
    routed: bool,
}

type Table = [Option<Row>; 2];
static TABLE: OnceLock<Table> = OnceLock::new();

// Construct a table-validation error for the caller.
fn bad() -> io::Error {
    io::ErrorKind::InvalidInput.into()
}

// Decode one configured contact and validate its fields.
fn parse(text: &str) -> io::Result<Table> {
    let mut rows = [None, None];
    for line in text.lines() {
        let fields: Vec<_> = line.split('#').next().unwrap().split_whitespace().collect();
        if fields.is_empty() {
            continue;
        }
        let routed = fields.last() == Some(&"ion");
        let [id, bind, remote, apid, kind] = &fields[..fields.len() - usize::from(routed)] else {
            return Err(bad());
        };
        let i = match *id {
            "0" => 0,
            "1" => 1,
            _ => return Err(bad()),
        };
        let local: SocketAddrV4 = bind.parse().map_err(|_| bad())?;
        let peer: SocketAddrV4 = remote.parse().map_err(|_| bad())?;
        if !usable_contact(
            rows[i].is_none(),
            local != peer,
            local.port() != 0,
            peer.port() != 0,
            !peer.ip().is_unspecified(),
        ) || !apid.bytes().all(|b| b.is_ascii_digit())
            || !matches!(*kind, "0" | "1")
        {
            return Err(bad());
        }
        let channel = Channel::new(
            apid.parse().map_err(|_| bad())?,
            kind.parse().map_err(|_| bad())?,
        )
        .ok_or_else(bad)?;
        rows[i] = Some(Row {
            local,
            peer,
            channel,
            routed,
        });
    }
    if rows[0].is_none() {
        return Err(bad());
    }
    Ok(rows)
}

/// Pin both addresses to the protected role and reuse the immutable snapshot.
pub(super) fn load(path: std::ffi::OsString) -> io::Result<u32> {
    use std::env::{var, var_os};
    if var_os("RUST_BPNODE_ROUTING_TABLE").is_some()
        || var_os("RUST_BPNODE_EPP").is_some()
        || std::env::vars_os().any(|(n, _)| n.to_string_lossy().starts_with("RUST_BPNODE_LTP_"))
    {
        return Err(bad());
    }
    let relay = match var("RUST_BPNODE_EPP_ROLE").as_deref() {
        Ok("relay") => true,
        Ok("source" | "destination") => false,
        _ => return Err(bad()),
    };
    let mask = if relay { 3 } else { 1 };
    if TABLE.get().is_some() {
        return Ok(mask);
    }
    let rows = read_table(path)?;
    if rows[1].is_some() != relay {
        return Err(bad());
    }
    if relay && rows[0].is_some_and(|row| row.routed) {
        return Err(bad());
    }
    let validate_bindings = || {
        for (id, row) in rows.iter().flatten().enumerate() {
            let prefix = if id == 0 {
                "RUST_BPNODE_"
            } else {
                "RUST_BPNODE_EPP_UPSTREAM_"
            };
            for (name, value) in [("LISTEN", row.local), ("PEER", row.peer)] {
                if var(format!("{prefix}{name}"))
                    .ok()
                    .and_then(|s| s.parse().ok())
                    != Some(value)
                {
                    return Err(bad());
                }
            }
        }
        Ok::<_, io::Error>(())
    };
    validate_bindings()?;
    TABLE.set(rows).map_err(|_| bad())?;
    Ok(mask)
}

// Look up the selected managed contact.
pub(super) fn get(id: usize, local: SocketAddrV4, peer: SocketAddrV4) -> io::Result<Channel> {
    let row = TABLE.get().and_then(|r| r[id]).ok_or_else(bad)?;
    if (local, peer) != (row.local, row.peer) {
        return Err(bad());
    }
    Ok(row.channel)
}

/// Only an explicitly routed return contact changes the signed primary.
pub(super) fn routed() -> bool {
    TABLE
        .get()
        .is_some_and(|rows| rows.iter().flatten().any(|r| r.routed))
}

// [T039] Apply managed SPP channel settings during dispatch.
#[test]
fn managed_contacts() {
    let row = "0 127.0.0.1:1010 127.0.0.1:1011 123 0";
    assert!(parse(row).is_ok());
    for s in [
        String::new(),
        format!("{row}\n{row}"),
        row.replace("123", "2047"),
        format!("{row} 0"),
        row.replacen("0 ", "1 ", 1),
        row.replace("1010", "1011"),
        row.replace("123 0", "123 2"),
    ] {
        assert!(parse(&s).is_err());
    }
}

// Check the contact's configuration against the requested direction.
fn usable_contact(vacant: bool, distinct: bool, bound: bool, port: bool, specified: bool) -> bool {
    vacant && distinct && bound && port && specified
}

// Load and validate the managed contact table before use.
fn read_table(path: std::ffi::OsString) -> io::Result<Table> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)?
        .take(4097)
        .read_to_string(&mut text)?;
    if text.len() > 4096 {
        return Err(bad());
    }
    parse(&text)
}

// [SPP05] Require distinct usable endpoints and an available SPP contact slot.
#[test]
fn mcdc_spp_contacts_policy() {
    crate::decision::observe(
        "usable_contact",
        |[vacant, distinct, bound, port, specified]| {
            usable_contact(vacant, distinct, bound, port, specified)
        },
        &[31],
    );
}

#[cfg(all(
    test,
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod flight_checks {
    use super::*;
    // [T512] Enforce SPP managed channel binding policy.
    #[test]
    fn spp_binding_profile() {
        use crate::assurance::cases;
        const BASE: &str = "0 127.0.0.1:1010 127.0.0.1:1011 123 0";
        let relay = format!("{BASE}\n1 127.0.0.1:1012 127.0.0.1:1013 124 1");
        assert!(parse(&format!("# comment\n{BASE}")).is_ok());
        for bad in [
            BASE.replace("1010", "0"),
            BASE.replace("1011", "0"),
            BASE.replace("123", "x"),
            BASE.replace("123 0", "123 2"),
        ] {
            assert!(parse(&bad).is_err());
        }
        cases(
            "spp_contacts::flight_checks::spp_binding_profile",
            &[
                (
                    "source",
                    "EPP_ROLE=source LISTEN=127.0.0.1:1010 PEER=127.0.0.1:1011",
                ),
                ("reject", "EPP_ROLE=source ROUTING_TABLE=x"),
                ("reject", "EPP_ROLE=source EPP=1"),
                ("reject", "EPP_ROLE=source LTP_ENGINE_ID=1"),
                (
                    "reject",
                    "EPP_ROLE=source LISTEN=127.0.0.1:1010 PEER=127.0.0.1:1012",
                ),
                ("two", "EPP_ROLE=source"),
                ("relay", "EPP_ROLE=relay"),
            ],
            |case| {
                let text = match case {
                    "two" => relay.clone(),
                    "relay" => relay.replace("123 0", "123 0 ion"),
                    _ => BASE.into(),
                };
                std::fs::write("table", text).unwrap();
                if case == "source" {
                    assert_eq!(load("table".into()).unwrap(), 1);
                    assert_eq!(load("missing".into()).unwrap(), 1);
                    let (a, b) = (
                        "127.0.0.1:1010".parse().unwrap(),
                        "127.0.0.1:1011".parse().unwrap(),
                    );
                    assert!(get(0, a, b).is_ok());
                    assert!(get(0, b, a).is_err());
                } else {
                    assert!(load("table".into()).is_err());
                }
            },
        );
    }
}

// Supplemental dispatch qualification.
#[cfg(all(
    test,
    target_os = "linux",
    feature = "software",
    feature = "stcp",
    feature = "tcpcl",
    feature = "ltp",
    feature = "epp",
    feature = "spp"
))]
mod dispatch_checks {
    use super::*;
    // [T547] Bound the SPP table file read independently of parser handling of whitespace.
    #[test]
    fn table_size_rejects_trailing_input() {
        let file = std::env::temp_dir().join(format!("spp-table-{}", std::process::id()));
        let mut f = std::fs::File::create_new(&file).unwrap();
        use std::io::Write;
        f.write_all(&[b' '; 4096]).unwrap();
        let valid = read_table(file.clone().into_os_string()).is_ok();
        assert_eq!(valid, parse(&" ".repeat(4096)).is_ok());
        f.write_all(b" ").unwrap();
        assert!(read_table(file.clone().into_os_string()).is_err());
        std::fs::remove_file(file).unwrap();
    }
}
