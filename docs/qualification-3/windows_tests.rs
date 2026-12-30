// SPDX-License-Identifier: Apache-2.0
#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use std::fs;

    /// Check file IDs using an alias, an independent copy and a device without a file ID.
    #[test]
    fn compare_native_file_ids() {
        let root = std::env::temp_dir().join(format!("file-ids-{}",std::process::id()));
        fs::create_dir(&root).unwrap();
        let a = root.join("first");
        let b = root.join("alias");
        let c = root.join("copy");
        fs::write(&a, b"data").unwrap();
        fs::hard_link(&a, &b).unwrap();
        fs::copy(&a, &c).unwrap();
        assert!(same_file(&a, &b).unwrap());
        assert!(!same_file(&a, &c).unwrap());
        assert!(fs::File::open("NUL").is_ok());
        assert!(same_file(&a, Path::new("NUL")).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    /// Verify an invalid path or occupied destination preserves both versions.
    #[test]
    fn publish_without_overwrite() {
        let root = std::env::temp_dir().join(format!("publish-once-{}",std::process::id()));
        fs::create_dir(&root).unwrap();
        let staged = root.join("temp");
        let final_name = root.join("record");
        fs::write(&staged, b"first").unwrap();
        assert_eq!(publish_new(&staged,&root.join("bad\0tail")).unwrap_err().kind(),
                   io::ErrorKind::InvalidInput);
        publish_new(&staged, &final_name).unwrap();
        assert!(!staged.try_exists().unwrap());
        fs::write(&staged, b"next").unwrap();
        assert!(publish_new(&staged, &final_name).is_err());
        assert_eq!(fs::read(&staged).unwrap(), b"next");
        assert_eq!(fs::read(&final_name).unwrap(), b"first");
        fs::remove_dir_all(root).unwrap();
    }
}
