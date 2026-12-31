// SPDX-License-Identifier: Apache-2.0
// Appended to the disposable qualification copy only.
#[allow(dead_code)]
mod __uc75 {
    use std::{cell::RefCell, collections::HashSet, fs::OpenOptions, io::Write};

    /// Retain the actual operand before negation and return it without conversion.
    pub fn tap(value: bool, inputs: &mut u32, index: usize) -> bool {
        *inputs |= (1 + value as u32) << (2 * index);
        value
    }

    /// Keep actual evaluations distinct from independently sampled predicate inputs.
    pub fn save(site: usize, actual: u32, sampled: u32, result: bool) {
        thread_local! {
            static SEEN: RefCell<HashSet<(usize, u32, u32, bool)>> = RefCell::default();
        }
        if !SEEN.with(|s| s.borrow_mut().insert((site, actual, sampled, result))) {
            return;
        }
        let exec = std::env::current_exe().unwrap();
        let binary = exec.file_name().unwrap().to_str().unwrap();
        let t = std::thread::current();
        let label = t.name().unwrap_or("-");
        let label = if label
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || b"_-:.".contains(&v))
        {
            label
        } else {
            "-"
        };
        let row = format!(
            "{site},{actual},{sampled},{},{binary},{label}\n",
            result as u8
        );
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(std::env::var_os("UC_LOG").unwrap())
            .unwrap();
        f.write_all(row.as_bytes()).unwrap();
    }
}
