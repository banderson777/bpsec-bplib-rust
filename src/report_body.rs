//! Structural validation for archived reports in the lab IPN profile.
use crate::bundle::{decode_ipn, decode_uint, expect};
use std::collections::BTreeSet;

type Validation = Result<(), &'static str>;

/// Consume one bounded CBOR value for opaque legacy data and reserved event codes.
fn skip(input: &mut &[u8], depth: usize) -> Validation {
    if depth > 16 {
        return Err("excessive report nesting");
    }
    let head = *input.first().ok_or("missing report item")?;
    let kind = head & 0xe0;
    let size = decode_uint(input, kind)?;
    match kind {
        0 | 0x20 => Ok(()),
        0xe0 if head == 0xf4 || head == 0xf5 => Ok(()),
        0x40 | 0x60 => read_string(input, kind, size),
        0x80 | 0xa0 => {
            let mut keys = BTreeSet::new();
            for _ in 0..size {
                if kind == 0xa0 && !keys.insert(decode_uint(input, 0)?) {
                    return Err("duplicate report map key");
                }
                skip(input, depth + 1)?;
            }
            Ok(())
        }
        _ => Err("unsupported report item"),
    }
}

/// Validate all BSR assertions, the subject identity and optional fragment fields.
fn status(input: &mut &[u8]) -> Validation {
    let fields = decode_uint(input, 0x80)?;
    if !matches!(fields, 4 | 6) {
        return Err("invalid report field count");
    }
    assertions(input)?;
    decode_uint(input, 0)?;
    decode_ipn(input)?;
    expect(input, &[0x82])?;
    for _ in 0..(fields - 2) {
        decode_uint(input, 0)?;
    }
    Ok(())
}

/// Validate one compact sequence without expanding its included or excluded runs.
fn sequence(input: &mut &[u8]) -> Validation {
    let count = decode_uint(input, 0x80)?;
    if !matches!(count, 3 | 4) {
        return Err("invalid sequence size");
    }
    if input.first().is_some_and(|b| b & 0xe0 == 0x80) {
        decode_ipn(input)?;
    } else if decode_uint(input, 0)? == 0 {
        return Err("expected positive sequence ID");
    }
    read_ranges(input)?;
    if count == 4 {
        decode_ipn(input)?;
    }
    Ok(())
}

/// Check the entire administrative record body and return its archive suffix.
pub(crate) fn validate(kind: u64, mut body: &[u8]) -> Result<&'static str, &'static str> {
    let suffix = match kind {
        1 => {
            status(&mut body)?;
            "bsr.cbor.gz"
        }
        3 => {
            skip(&mut body, 0)?;
            "crs.cbor"
        }
        14 => {
            event_map(&mut body)?;
            "crs.cbor"
        }
        _ => return Err("unsupported report record"),
    };
    if !body.is_empty() {
        return Err("trailing report data");
    }
    Ok(suffix)
}

// Consume a string from the report body at the current cursor.
fn read_string(input: &mut &[u8], kind: u8, size: u64) -> Validation {
    let (value, rest) = input
        .split_at_checked(usize::try_from(size).map_err(|_| "oversize string")?)
        .ok_or("truncated string")?;
    if kind == 0x60 {
        std::str::from_utf8(value).map_err(|_| "invalid report text")?;
    }
    *input = rest;
    Ok(())
}

// Read the report's encoded range list.
fn read_ranges(input: &mut &[u8]) -> Validation {
    let mut first = decode_uint(input, 0)?;
    let runs = if input.first().is_some_and(|b| b & 0xe0 == 0x80) {
        decode_uint(input, 0x80)?
    } else {
        1
    };
    if runs % 2 == 0 {
        return Err("invalid sequence range");
    }
    for i in 0..runs {
        let length = decode_uint(input, 0)?.checked_sub(1).ok_or("empty range")?;
        let end = first.checked_add(length).ok_or("sequence range overflow")?;
        if i + 1 < runs {
            first = end.checked_add(1).ok_or("sequence range overflow")?;
        }
    }
    Ok(())
}

// Collect the status assertions carried in the report.
fn assertions(input: &mut &[u8]) -> Validation {
    let count = decode_uint(input, 0x80)?;
    if count < 4 {
        return Err("missing status assertions");
    }
    for _ in 0..count {
        let length = decode_uint(input, 0x80)?;
        let asserted = match input.first() {
            Some(0xf4) => false,
            Some(0xf5) => true,
            _ => return Err("expected status boolean"),
        };
        *input = &input[1..];
        match (length, asserted) {
            (1, _) => (),
            (2, true) => {
                decode_uint(input, 0)?;
            }
            _ => return Err("invalid status timestamp"),
        }
    }
    Ok(())
}

// Associate each recorded event with its report fields.
fn event_map(input: &mut &[u8]) -> Validation {
    let mut codes = BTreeSet::new();
    for _ in 0..decode_uint(input, 0xa0)? {
        let code = decode_uint(input, 0)?;
        if !codes.insert(code) {
            return Err("duplicate CRS event code");
        }
        if code > 5 {
            skip(input, 0)?;
            continue;
        }
        for _ in 0..decode_uint(input, 0x80)? {
            sequence(input)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Reject incomplete records, extra fields, and impossible sequence ranges.
    #[test]
    fn rejects_invalid_bodies() {
        assert!(validate(1, &[0x84]).is_err());
        assert!(validate(14, &[0xa1]).is_err());
        assert!(validate(3, &[0x80, 0]).is_err());
        assert!(validate(14, &[0xa1, 1, 0x81, 0x83, 1, 1, 0]).is_err());
        assert!(validate(14, &[0xa2, 1, 0x80, 1, 0x80]).is_err());
    }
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
    // [T496] Check reserved events and opaque report items.
    #[test]
    fn reserved_events_and_opaque_values() {
        for wire in [
            &[0xf4][..],
            &[0xf5],
            &[0x41, 0xff],
            &[0x61, b'a'],
            &[0xa1, 1, 0x81, 0x20],
        ] {
            assert_eq!(validate(3, wire), Ok("crs.cbor"));
        }
        assert!(validate(14, &[0xa1, 6, 0xf5]).is_ok());
        for wire in [
            &[0xf6][..],
            &[0x61, 0xff],
            &[0xa2, 1, 1, 1, 0],
            &[0x81, 0x42, 1],
        ] {
            assert!(validate(3, wire).is_err());
        }
        let mut nested = vec![0x81; 16];
        nested.push(0);
        assert!(validate(3, &nested).is_ok());
        nested.insert(0, 0x81);
        assert!(validate(3, &nested).is_err());
    }
    // [T495] Validate report ranges and fragment fields.
    #[test]
    fn compact_report_ranges_and_fragment_fields() {
        let eid = [0x82, 2, 0x82, 10, 1];
        let mut report = vec![
            0x86, 0x84, 0x82, 0xf5, 1, 0x81, 0xf4, 0x81, 0xf4, 0x81, 0xf4, 0,
        ];
        report.extend(eid);
        report.extend([0x82, 1, 2, 0, 3]);
        assert!(validate(1, &report).is_ok());
        for wire in [&[0x85][..], &[0x84, 0x83]] {
            assert!(validate(1, wire).is_err());
        }
        let mut map = vec![0xa1, 1, 0x81, 0x84];
        map.extend(eid);
        map.extend([1, 0x83, 1, 1, 2]);
        map.extend(eid);
        assert!(validate(14, &map).is_ok());
        for seq in [
            &[0x82][..],
            &[0x83, 0, 1, 1],
            &[0x83, 1, 1, 0x82, 1, 2],
            &[0x83, 1, 0x1b, 255, 255, 255, 255, 255, 255, 255, 255, 2],
        ] {
            let mut body = vec![0xa1, 1, 0x81];
            body.extend(seq);
            assert!(validate(14, &body).is_err());
        }
    }
}
