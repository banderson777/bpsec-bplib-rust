// SPDX-License-Identifier: Apache-2.0
//! Crash-replayable file publication for a single writer in a private directory.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

// Report a delivery conflict when saved output disagrees with incoming data.
fn conflict() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "conflicting delivery")
}

/// Require an existing regular file with exactly this content.
pub fn verify(path: &Path, data: &[u8]) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() != data.len() as u64 {
        return Err(conflict());
    }
    let mut file = File::open(path)?;
    let mut buf = [0u8; 4096];
    for chunk in data.chunks(buf.len()) {
        file.read_exact(&mut buf[..chunk.len()])?;
        if &buf[..chunk.len()] != chunk {
            return Err(conflict());
        }
    }
    if file.read(&mut buf[..1])? != 0 {
        return Err(conflict());
    }
    Ok(())
}

/// Install up to eight records without replacement. On error keep every inbox
/// item for replay. Visible files may form a prefix until the directory barrier.
/// Only this function may create these names in the dedicated output directory.
pub fn publish(dir: &Path, records: &[(u64, &[u8])]) -> io::Result<()> {
    if !(1..=8).contains(&records.len())
        || records
            .iter()
            .enumerate()
            .any(|(i, r)| records[..i].iter().any(|p| p.0 == r.0))
    {
        return Err(conflict());
    }
    let directory = File::open(dir)?;
    for &(id, data) in records {
        publish_one(dir, id, data)?;
    }
    directory.sync_all()
}

// One-shot test barrier between staging cleanup and final-name lookup.
#[cfg(all(test, target_os = "linux"))]
thread_local! {
    static LOOKUP_RACE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Replace the private test directory only when requested by the current test.
#[cfg(all(test, target_os = "linux"))]
fn replace_parent_for_test(dir: &Path) -> io::Result<()> {
    if LOOKUP_RACE.replace(false) {
        fs::rename(dir, dir.with_extension("held"))?;
        fs::write(dir, b"blocked")?;
    }
    Ok(())
}

// Verify a prior publication or stage and sync the exact record before linking its final name.
fn publish_one(dir: &Path, id: u64, data: &[u8]) -> io::Result<()> {
    let path = dir.join(format!("record-{id}.adu"));
    let tmp = dir.join(format!("record-{id}.adu.tmp"));
    match fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => (),
    }
    #[cfg(all(test, target_os = "linux"))]
    replace_parent_for_test(dir)?;
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            // All published files passed sync_data before the link.
            verify(&path, data)?;
            File::open(&path)?.sync_data()?;
            return Ok(());
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    file.write_all(data)?;
    file.sync_data()?;
    fs::hard_link(&tmp, &path)?;
    fs::remove_file(tmp)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host_custody::Store;
    // [DB04] Commit grouped deliveries atomically.
    #[test]
    fn exact_group_or_rollback() {
        let db = Store::open(Path::new(":memory:")).unwrap();
        let first = [1; 17];
        let second = [2; 17];
        db.accept(&first).unwrap();
        db.accept(&second).unwrap();
        let mut stale = second;
        stale[16] = 0;
        assert!(db.release_local_group(&[&first, &stale]).is_err());
        assert!(db.release_local_group(&[&first, &first]).is_err());
        assert!(db.is_pending(&first).unwrap() && db.is_pending(&second).unwrap());
        db.release_local_group(&[&first, &second]).unwrap();
        assert!(db.pending_sequences(0, 8).unwrap().is_empty());
    }

    // [DB05] Prevent conflicting partial delivery replay.
    #[test]
    fn replay_partial_group_and_refuse_conflicts() {
        let root = std::env::temp_dir().join(format!("delivery-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let next = root.join("record-2.adu");
        fs::create_dir(&next).unwrap();
        let group: &[(u64, &[u8])] = &[(1, b"one"), (2, b"two")];
        assert!(publish(&root, group).is_err());
        verify(&root.join("record-1.adu"), b"one").unwrap();
        fs::remove_dir(&next).unwrap();
        fs::write(root.join("record-2.adu.tmp"), b"partial").unwrap();
        publish(&root, group).unwrap();
        publish(&root, group).unwrap();
        assert!(publish(&root, &[(2, b"six")]).is_err());
        assert!(publish(&root, &[(1, b"one"), (1, b"one")]).is_err());
        assert!(publish(&root, &[(0, b"" as &[u8]); 9]).is_err());
        verify(&next, b"two").unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&next, root.join("record-3.adu")).unwrap();
            assert!(publish(&root, &[(3, b"two")]).is_err());
        }
        fs::remove_dir_all(root).unwrap();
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
    // [T484] Fail closed on conflicting publication paths and replay exact data.
    #[test]
    fn no_replacement_on_directory_collision() {
        let dir = std::env::temp_dir().join(format!("rust-inbox-check-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let tmp = dir.join("record-1.adu.tmp");
        fs::create_dir(&tmp).unwrap();
        let records = [(1, b"flight".as_slice())];
        assert!(publish(&dir, &records).is_err());
        fs::remove_dir(&tmp).unwrap();
        let dest = dir.join("record-1.adu");
        fs::create_dir(&dest).unwrap();
        assert!(publish(&dir, &records).is_err());
        fs::remove_dir(&dest).unwrap();
        publish(&dir, &records).unwrap();
        assert!(verify(&dest, b"fligh").is_err());
        verify(&dest, b"flight").unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}

// Supplemental recovery qualification.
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
mod recovery_checks {
    use super::*;
    /// [T630] Lose the parent directory after cleanup. Preserve the published prefix,
    /// propagate the real lookup error and replay both records after restoration.
    #[test]
    fn retry_publication_after_parent_replacement() {
        let dir = std::env::temp_dir().join(format!("delivery-race-{}", std::process::id()));
        let held = dir.with_extension("held");
        assert!(!held.try_exists().unwrap());
        fs::create_dir(&dir).unwrap();
        let records = [(1, &b"one"[..]), (2, &b"two"[..])];
        publish(&dir, &records[..1]).unwrap();
        LOOKUP_RACE.with(|hook| hook.set(true));
        let error = publish(&dir, &records[1..]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotADirectory);
        assert_eq!(fs::read(&dir).unwrap(), b"blocked");
        verify(&held.join("record-1.adu"), b"one").unwrap();
        assert!(!held.join("record-2.adu").try_exists().unwrap());
        fs::remove_file(&dir).unwrap();
        fs::rename(held, &dir).unwrap();
        publish(&dir, &records).unwrap();
        verify(&dir.join("record-1.adu"), b"one").unwrap();
        verify(&dir.join("record-2.adu"), b"two").unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    // [T567] Detect more bytes than the metadata reports and preserve a published record on invalid path lookup.
    #[test]
    fn publication_rejects_inconsistent_length_and_failed_lookup() {
        // procfs supplies a regular file with a zero stat size but nonempty data.
        assert_eq!(
            verify(Path::new("/proc/self/status"), b"")
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        let dir = std::env::temp_dir().join(format!("publish-retry-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        publish_one(&dir, 1, b"one").unwrap();
        let file = dir.join("record-1.adu");
        assert_eq!(
            publish_one(&file, 2, b"two").unwrap_err().kind(),
            io::ErrorKind::NotADirectory
        );
        assert_eq!(fs::read(file).unwrap(), b"one");
        fs::remove_dir_all(dir).unwrap();
    }
}
