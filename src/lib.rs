//! sidecar — standalone SLIP-39, SLIP-0021 and Polyseed secret/mnemonic tool.

pub mod keys;
pub mod polyseed;
pub mod slip21;
pub mod slip39;

use rand::Rng as _;
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("internal crypto error")]
    Crypto,
}

/// NFC-normalise into a Zeroizing buffer that is PRE-SIZED so it never
/// reallocates: `collect()` grows by doubling, and every realloc frees
/// the old buffer (a secret prefix) without wiping it. NFC expands
/// UTF-8 by at most 3x (Unicode stability policy), so 3x+4 always fits.
pub fn nfc(s: &str) -> Zeroizing<String> {
    let cap = s.len() * 3 + 4;
    let mut out = Zeroizing::new(String::with_capacity(cap));
    let cap0 = out.capacity();
    for c in s.nfc() {
        out.push(c);
    }
    debug_assert_eq!(out.capacity(), cap0, "nfc buffer reallocated");
    out
}

/// Stack bytes overwritten after each public secret-processing operation.
const STACK_SCRUB: usize = 64 * 1024;

/// Run one whole public operation, then overwrite the dead stack its
/// callees used. Zeroizing wipes buffers we own; this covers temporaries
/// left in dead frames by dependencies.
pub fn scrubbed<T>(f: impl FnOnce() -> T) -> T {
    let r = run_frame(f);
    scrub_stack();
    r
}

#[inline(never)]
fn run_frame<T>(f: impl FnOnce() -> T) -> T {
    f()
}

#[inline(never)]
fn scrub_stack() {
    let mut buf = [0u8; STACK_SCRUB];
    buf.zeroize();
    std::hint::black_box(&mut buf);
}

/// ChaCha20 seeded straight from the OS (getrandom), NOT via `rand::rng()`:
/// ThreadRng keeps a buffered, unwiped seed for the life of the process.
pub(crate) fn csprng() -> Result<ChaCha20Rng, Error> {
    ChaCha20Rng::try_from_rng(&mut rand::rngs::SysRng).map_err(|_| Error::Crypto)
}

/// `len` uniformly random bytes from the OS-seeded CSPRNG. The output is
/// allocated once and wiped on drop; generator state is stack-scrubbed.
pub fn random_bytes(len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
    scrubbed(|| {
        let mut rng = csprng()?;
        let mut out = Zeroizing::new(vec![0u8; len]);
        rng.fill_bytes(&mut out[..]);
        Ok(out)
    })
}
