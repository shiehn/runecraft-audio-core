//! SHA-256 through CommonCrypto (macOS only): the system's corecrypto, with the ARMv8 SHA instructions. About 5x the
//! portable `sha2` 0.10 on an M4. Other targets hash with the portable `sha2` in the callers.
//!
//! SAFETY contract of this module: the context is the SDK's `CC_SHA256_CTX` (`CommonDigest.h`), a C struct of 26
//! `uint32_t`s with no pointers, so it may be moved and bitwise-copied like any Rust value (a copy is an independent
//! context, which is what `Clone` relies on). Every call takes a live `&mut` to that context and, for input, a live
//! borrowed slice whose length is passed with it, cut into pieces of at most `u32::MAX` bytes (`CC_LONG` is 32-bit).
//! The output is a 32-byte array owned by the caller. CommonCrypto keeps no pointer to either after a call returns,
//! takes no lock and allocates nothing.
//!
//! Not for the realtime thread: hashing is the writer's and the supervisor's work (package commits, verification,
//! dedupe), never the audio callback's. The `assert_eq!(rc, 1)` checks panic rather than return a wrong content
//! address. They run on the thread that hashes, and the writer thread's policy for any panic is the same as for a write
//! error: a caller that stores by content refuses further commits rather than abort the process.

use std::ffi::c_void;

/// `CC_SHA256_CTX` from `<CommonCrypto/CommonDigest.h>` (`CC_LONG` is `uint32_t`).
#[repr(C)]
#[derive(Clone, Copy)]
struct CcSha256Ctx {
    count: [u32; 2],
    hash: [u32; 8],
    wbuf: [u32; 16],
}

/// `sizeof(CC_SHA256_CTX)` in the SDK: 26 `uint32_t`s. The test `the_context_matches_the_sdk_header` compiles the
/// header and compares, so an SDK change fails the suite, not a digest.
const CC_SHA256_CTX_SIZE: usize = 104;
const _: () = assert!(std::mem::size_of::<CcSha256Ctx>() == CC_SHA256_CTX_SIZE);

// CommonCrypto lives in libSystem (`/usr/lib/system/libcommonCrypto.dylib`, re-exported), which every macOS binary
// links already; it is a system library, not a dependency (N10).
unsafe extern "C" {
    fn CC_SHA256_Init(c: *mut CcSha256Ctx) -> i32;
    fn CC_SHA256_Update(c: *mut CcSha256Ctx, data: *const c_void, len: u32) -> i32;
    fn CC_SHA256_Final(md: *mut u8, c: *mut CcSha256Ctx) -> i32;
}

/// The most bytes handed to one `CC_SHA256_Update` (its length is a `CC_LONG`, 32-bit).
const MAX_UPDATE: usize = 1 << 30;

/// A streaming SHA-256: `new`, any number of `update`s, `finalize`. `Clone` forks the stream.
#[derive(Clone)]
pub struct Sha256 {
    ctx: CcSha256Ctx,
}

impl Sha256 {
    /// An empty stream (`CC_SHA256_Init`; panics if it ever fails).
    pub fn new() -> Self {
        let mut ctx = CcSha256Ctx {
            count: [0; 2],
            hash: [0; 8],
            wbuf: [0; 16],
        };
        // SAFETY: ctx is a live, writable CC_SHA256_CTX for the call (the module's contract).
        let rc = unsafe { CC_SHA256_Init(&mut ctx) };
        // CommonCrypto documents 1 as success and has no failure path; a wrong digest would be a silent content
        // address error, so anything else stops here.
        assert_eq!(rc, 1, "CC_SHA256_Init returned {rc}");
        Sha256 { ctx }
    }

    /// Adds `bytes` to the stream (in pieces of at most 1 GiB; panics if CommonCrypto ever fails).
    pub fn update(&mut self, bytes: &[u8]) {
        self.update_in_pieces(bytes, MAX_UPDATE);
    }

    /// `update`, `bytes` cut into pieces of at most `max` bytes (`max` <= MAX_UPDATE; the tests use a small one).
    fn update_in_pieces(&mut self, bytes: &[u8], max: usize) {
        assert!(max > 0 && max <= MAX_UPDATE);
        for piece in bytes.chunks(max) {
            // SAFETY: self.ctx is live and initialised; piece is a live borrowed slice of piece.len() bytes, which is
            // at most max <= MAX_UPDATE and so fits a CC_LONG.
            let rc = unsafe {
                CC_SHA256_Update(
                    &mut self.ctx,
                    piece.as_ptr().cast::<c_void>(),
                    piece.len() as u32,
                )
            };
            assert_eq!(rc, 1, "CC_SHA256_Update returned {rc}");
        }
    }

    /// The 32-byte digest of everything added; consumes the stream.
    pub fn finalize(mut self) -> [u8; 32] {
        let mut md = [0u8; 32];
        // SAFETY: md is a live 32-byte buffer (CC_SHA256_DIGEST_LENGTH); self.ctx is live and initialised and is
        // consumed with self.
        let rc = unsafe { CC_SHA256_Final(md.as_mut_ptr(), &mut self.ctx) };
        assert_eq!(rc, 1, "CC_SHA256_Final returned {rc}");
        md
    }

    /// The digest of `bytes` in one call.
    pub fn digest(bytes: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(bytes);
        h.finalize()
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Sha256::new()
    }
}

#[cfg(test)]
mod tests {
    use super::Sha256;

    fn hex(d: [u8; 32]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    // FIPS 180-2 / NIST CSRC example vectors.
    #[test]
    fn known_vectors() {
        assert_eq!(
            hex(Sha256::digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(Sha256::digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let mut h = Sha256::new();
        let a = [b'a'; 1000];
        for _ in 0..1000 {
            h.update(&a);
        }
        assert_eq!(
            hex(h.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    /// The cut into `CC_LONG`-sized pieces is invisible in the digest (a small piece stands in for 1 GiB).
    #[test]
    fn pieces_do_not_change_the_digest() {
        let data: Vec<u8> = (0..10_000u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        for max in [1usize, 7, 64, 65, 9_999] {
            let mut h = Sha256::new();
            h.update_in_pieces(&data, max);
            assert_eq!(h.finalize(), Sha256::digest(&data), "max {max}");
        }
    }

    /// Bit-identical to `sha2` (the non-macOS backend) across piece boundaries: a small `max` stands in for the
    /// 1 GiB `CC_LONG` cut, so the chunking path is covered by the differential test, not only by FIPS vectors.
    #[test]
    fn pieces_match_sha2_across_boundaries() {
        use sha2::Digest;
        let mut x: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        };
        for len in [
            0usize, 1, 63, 64, 65, 127, 128, 129, 1000, 4096, 4097, 70_001,
        ] {
            let data: Vec<u8> = (0..len).map(|_| next()).collect();
            let want: [u8; 32] = sha2::Sha256::digest(&data).into();
            for max in [1usize, 3, 63, 64, 65, 4096] {
                let mut h = Sha256::new();
                h.update_in_pieces(&data, max);
                assert_eq!(h.finalize(), want, "len {len} max {max}");
            }
        }
    }

    /// The Rust struct's size equals the SDK's `sizeof(CC_SHA256_CTX)`. Skipped (with a message) when no C compiler
    /// is installed; the lab and CI Macs have the Command Line Tools.
    #[test]
    fn the_context_matches_the_sdk_header() {
        let dir = std::env::temp_dir().join(format!("runecraft-ipc-ccsize-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("ccsize.c");
        let bin = dir.join("ccsize");
        std::fs::write(
            &src,
            "#include <CommonCrypto/CommonDigest.h>\n#include <stdio.h>\n\
             int main(void) { printf(\"%zu\", sizeof(CC_SHA256_CTX)); return 0; }\n",
        )
        .unwrap();
        let built = std::process::Command::new("cc")
            .arg(&src)
            .arg("-o")
            .arg(&bin)
            .status();
        match built {
            Ok(s) if s.success() => {
                let out = std::process::Command::new(&bin).output().unwrap();
                let size: usize = String::from_utf8(out.stdout).unwrap().parse().unwrap();
                assert_eq!(
                    size,
                    super::CC_SHA256_CTX_SIZE,
                    "the SDK's CC_SHA256_CTX changed size"
                );
            }
            _ => eprintln!("the_context_matches_the_sdk_header: no C compiler, skipped"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_clone_is_an_independent_stream() {
        let mut a = Sha256::new();
        a.update(b"abc");
        let b = a.clone();
        a.update(b"def");
        assert_eq!(b.finalize(), Sha256::digest(b"abc"));
        assert_eq!(a.finalize(), Sha256::digest(b"abcdef"));
    }
}
