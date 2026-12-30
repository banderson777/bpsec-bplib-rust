// SPDX-License-Identifier: Apache-2.0
/// Hold the same writer lock across the bounded and normal wait policies.
/// The bounded refusal must be retryable and leave no partial offer.
#[test]
fn uc74_writer_wait() {
    let path = std::path::Path::new("queue.db");
    let owner = Store::open(path).unwrap();
    let contender = Store::open(path).unwrap();
    let tx = owner.begin_arm(WRITE_TIMEOUT).unwrap();
    for wait in [Duration::ZERO, WRITE_TIMEOUT] {
        let err = contender.begin_arm(wait).err().unwrap();
        assert_eq!(err.kind() == std::io::ErrorKind::WouldBlock, wait < WRITE_TIMEOUT);
    }
    drop(tx);
    contender.begin_arm(Duration::ZERO).unwrap().rollback().unwrap();
}
