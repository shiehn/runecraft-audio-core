//! a refused `mlock` of a range (a 0 memlock limit) is an error with the rounded size, wires nothing and counts
//! nothing; a `Mapping` stays usable unwired. One `#[test]`: the limit is process-wide.
#![allow(clippy::disallowed_methods, clippy::disallowed_types)]

use runecraft_rt::os;

#[test]
fn a_refused_wire_is_an_error_and_counts_nothing() {
    let page = os::page_size();
    assert!(os::set_memlock_soft_limit(0));
    let (m, _fd) = runecraft_ipc::bridge::Mapping::create(2 * page).unwrap();
    let e = m.wire().expect_err("mlock under a 0 limit");
    assert_eq!(e.bytes, m.len());
    assert_eq!(m.wired_bytes(), 0);
    assert_eq!(os::wired_range_bytes(), 0);
    m.u32(0).store(7, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(
        m.u32(0).load(std::sync::atomic::Ordering::Relaxed),
        7,
        "usable unwired"
    );
    assert!(os::wire_stack_top(64 * 1024).is_err());
    assert!(os::raise_memlock_soft_limit().is_some_and(|r| r.refused.is_none()));
    // The mapping's own length: the platform's page (4 KiB on Windows and Linux) need not be the mapping's granule.
    assert_eq!(m.wire().unwrap(), m.len(), "wired once the limit is raised");
}
