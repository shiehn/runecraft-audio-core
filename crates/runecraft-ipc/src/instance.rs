//! The random instance id (`getentropy`, nonzero, below 2^53) a telemetry header, a region header and a chain load
//! carry.

use std::io;

/// The instance id's exclusive bound: 2^53, the largest range exact as a JSON number in JavaScript.
pub const INSTANCE_ID_LIMIT: u64 = 1 << 53;

/// A random instance id: `getentropy`, nonzero, below 2^53 (exact as a JSON number in JavaScript).
pub fn instance_id() -> u64 {
    loop {
        let mut b = [0u8; 8];
        // SAFETY: b is live and its length (8 <= 256) is passed.
        #[cfg(unix)]
        let rc = unsafe { libc::getentropy(b.as_mut_ptr().cast(), b.len()) };
        // Windows: the system's preferred random source (`BCryptGenRandom`).
        #[cfg(windows)]
        let rc = match crate::win::random_u64() {
            Ok(v) => {
                b = v.to_le_bytes();
                0
            }
            Err(st) => st,
        };
        assert_eq!(rc, 0, "getentropy failed: {}", io::Error::last_os_error());
        let id = u64::from_le_bytes(b) % INSTANCE_ID_LIMIT;
        if id != 0 {
            return id;
        }
    }
}
