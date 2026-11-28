//! A shared-memory region as two processes see it: one side creates an unlinked mapping and gets the object that
//! hands it to a peer (over the control channel, as a descriptor); the peer maps it from that object. Both sides
//! touch the region only through bounds-checked atomics, so a misbehaving peer can race on values but never on plain
//! memory. Here both views live in one process. Run it with `cargo run -p runecraft-ipc --example runecraft_ipc_quickstart`.
use std::sync::atomic::Ordering;

use runecraft_ipc::bridge::Mapping;
use runecraft_ipc::digest::Sha256;
use runecraft_ipc::instance::instance_id;

const LEN: usize = 4096;

fn main() -> std::io::Result<()> {
    // The supervisor's side: no name ever exists in the file system.
    let (ours, handle) = Mapping::create(LEN)?;
    // The peer's side: what it builds from the object it received.
    let theirs = Mapping::from_transferable(handle, LEN)?;

    // A header word the peer checks, then a counter the two sides share.
    let id = instance_id();
    ours.u64(0).store(id, Ordering::Release);
    ours.u32(8).store(7, Ordering::Release);
    assert_eq!(theirs.u64(0).load(Ordering::Acquire), id);
    theirs.u32(8).fetch_add(1, Ordering::AcqRel);
    assert_eq!(ours.u32(8).load(Ordering::Acquire), 8);

    // Every value read from the region is untrusted: copy it out, then check it.
    let mut bytes = Vec::with_capacity(16);
    for w in ours.u32s(8, 4) {
        bytes.extend_from_slice(&w.load(Ordering::Acquire).to_le_bytes());
    }
    let digest = Sha256::digest(&bytes);
    println!(
        "region of {} bytes, instance {id:016x}, counter {}, digest {:02x}{:02x}..",
        ours.len(),
        ours.u32(8).load(Ordering::Acquire),
        digest[0],
        digest[1]
    );
    Ok(())
}

#[test]
fn the_example_runs() {
    main().expect("the example runs");
}
