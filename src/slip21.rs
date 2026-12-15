//! SLIP-0021 hierarchical deterministic symmetric key derivation
//! (<https://github.com/satoshilabs/slips/blob/master/slip-0021.md>).
//!
//! Master node:
//!   `I = HMAC-SHA512(Key = "Symmetric key seed", Data = S)`
//! Child node for UTF-8 label `L`:
//!   `I = HMAC-SHA512(Key = I[0..32], Data = 0x00 || L)`
//! At each node, `I[0..32]` is the derivation (chaining) key and `I[32..64]`
//! is the 32-byte symmetric output key.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use zeroize::Zeroizing;

pub const MIN_MASTER_SEED: usize = 16;
pub const MAX_MASTER_SEED: usize = 128;
pub const KEY_LEN: usize = 32;
pub const MIN_DERIVED_BYTES: usize = 16;

const MASTER_HMAC_KEY: &[u8] = b"Symmetric key seed";

/// Validated SLIP-0021 derivation path (`m/label1/label2/...`).
///
/// Requires at least one child label under `m/` so the root node is never
/// emitted accidentally. `/` separates segments; `\/` and `\\` represent a
/// literal `/` and `\` inside a label. Empty segments and ASCII control
/// characters (`0x00..=0x1f`, `0x7f`) are rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    labels: Vec<String>,
}

impl Path {
    pub fn parse(s: &str) -> Result<Path, String> {
        if s == "m" {
            return Err(
                "SLIP-0021 path must include at least one label after 'm/' (e.g. m/polyseed/0)"
                    .into(),
            );
        }
        let Some(rest) = s.strip_prefix("m/") else {
            return Err("SLIP-0021 path must start with 'm/' (e.g. m/polyseed/0)".into());
        };
        if rest.chars().any(|c| c.is_ascii_control()) {
            return Err("SLIP-0021 path must not contain ASCII control characters".into());
        }
        let mut labels = Vec::new();
        let mut cur = String::new();
        let mut chars = rest.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next() {
                    Some(esc @ ('/' | '\\')) => cur.push(esc),
                    Some(other) => {
                        return Err(format!(
                            "SLIP-0021 path has invalid escape '\\{other}' (only '\\/' and '\\\\' are supported)"
                        ));
                    }
                    None => {
                        return Err("SLIP-0021 path must not end with a trailing '\\'".into());
                    }
                },
                '/' => {
                    if cur.is_empty() {
                        return Err("SLIP-0021 path must not contain empty label segments".into());
                    }
                    labels.push(std::mem::take(&mut cur));
                }
                _ => cur.push(c),
            }
        }
        if cur.is_empty() {
            return Err("SLIP-0021 path must not contain empty label segments".into());
        }
        labels.push(cur);
        Ok(Path { labels })
    }

    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    /// Canonical `m/...` representation with `/` and `\` escaped inside labels.
    pub fn canonical(&self) -> String {
        let mut out = String::from("m");
        for l in &self.labels {
            out.push('/');
            for c in l.chars() {
                if matches!(c, '/' | '\\') {
                    out.push('\\');
                }
                out.push(c);
            }
        }
        out
    }
}

fn hmac_sha512_into(key: &[u8], prefix: Option<u8>, data: &[u8], out: &mut [u8; 64]) {
    use hmac::digest::FixedOutput;
    let mut mac = <Hmac<Sha512> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key");
    if let Some(b) = prefix {
        mac.update(&[b]);
    }
    mac.update(data);
    mac.finalize_into(out.into());
}

/// Derive the 64-byte SLIP-0021 master node `(I_L || I_R)` from `seed`
/// (`16..=128` bytes). Rejects 32-byte `polyseed_store` blobs to prevent
/// mistaking a leaf Polyseed backup for a master seed.
pub fn master_node(seed: &[u8]) -> Result<Box<Zeroizing<[u8; 64]>>, String> {
    if !(MIN_MASTER_SEED..=MAX_MASTER_SEED).contains(&seed.len()) {
        return Err(format!(
            "SLIP-0021 master seed is {} bytes; expected {MIN_MASTER_SEED}..={MAX_MASTER_SEED} bytes",
            seed.len()
        ));
    }
    if seed.len() == crate::polyseed::STORAGE_LEN
        && crate::polyseed::Polyseed::is_valid_storage(seed)
    {
        return Err(
            "32-byte input is a Polyseed storage record, not a SLIP-0021 master seed \
             (pass it directly to `sidecar polyseed encode` without --slip21)"
                .into(),
        );
    }
    Ok(crate::scrubbed(|| {
        let mut node = Box::new(Zeroizing::new([0u8; 64]));
        hmac_sha512_into(MASTER_HMAC_KEY, None, seed, &mut node);
        node
    }))
}

/// Step a 64-byte SLIP-0021 node `(I_L || I_R)` in place to its child for `label`.
fn step_child_raw(node: &mut [u8; 64], label: &str) {
    let mut next = Zeroizing::new([0u8; 64]);
    hmac_sha512_into(&node[..32], Some(0x00), label.as_bytes(), &mut next);
    *node = *next;
}

/// Step a 64-byte SLIP-0021 node `(I_L || I_R)` in place to its child for `label`,
/// scrubbing dead stack frames afterwards.
pub fn step_child(node: &mut [u8; 64], label: &str) {
    crate::scrubbed(|| step_child_raw(node, label));
}

/// Derive the 32-byte SLIP-0021 symmetric output key `I_R` (`node[32..64]`) at
/// `path` from `seed` (`16..=128` bytes).
pub fn derive(seed: &[u8], path: &Path) -> Result<Box<Zeroizing<[u8; KEY_LEN]>>, String> {
    let mut node = master_node(seed)?;
    crate::scrubbed(|| {
        for label in path.labels() {
            step_child_raw(&mut node, label);
        }
        let mut key = Box::new(Zeroizing::new([0u8; KEY_LEN]));
        key.copy_from_slice(&node[32..64]);
        Ok(key)
    })
}

/// Derive a Polyseed record at `path` from `seed`: takes the first 19 bytes of
/// the 32-byte SLIP-0021 output key at `path` and clears the top two bits of
/// byte 18 (`secret[18] &= 0x3f`) to form a canonical 150-bit Polyseed secret.
pub fn derive_polyseed(
    seed: &[u8],
    path: &Path,
    birthday: u16,
    features: u8,
) -> Result<crate::polyseed::Polyseed, String> {
    let key = derive(seed, path)?;
    crate::scrubbed(|| {
        let mut raw = Zeroizing::new([0u8; crate::polyseed::SECRET_LEN]);
        raw.copy_from_slice(&key[..crate::polyseed::SECRET_LEN]);
        raw[18] &= 0x3f;
        crate::polyseed::Polyseed::new(&raw[..], birthday, features)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .chunks(2)
            .map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn official_slip0021_vectors() {
        // Official SLIP-0021 test vector:
        // https://github.com/satoshilabs/slips/blob/master/slip-0021.md#test-vectors
        let seed = unhex("000102030405060708090a0b0c0d0e0f");
        let root = master_node(&seed).unwrap();
        assert_eq!(
            hex(&root[..32]),
            "e1b2593b65469b0f5b5a245aa1bd2cf0f496ce9892f16620ad87d3cb571d8be7"
        );
        assert_eq!(
            hex(&root[32..64]),
            "f53c27e79f63cc43d419a9b01c95c4a86c1fb56d33ed47719962253f9e8d7d86"
        );

        let k1 = derive(&seed, &Path::parse("m/SLIP-0021").unwrap()).unwrap();
        assert_eq!(
            hex(&k1[..]),
            "968a982be000cee083bde722c685dd4bc306eb954a2464f109037904847194d1"
        );

        let k2 = derive(
            &seed,
            &Path::parse("m/SLIP-0021/Master encryption key").unwrap(),
        )
        .unwrap();
        assert_eq!(
            hex(&k2[..]),
            "6e7738df0e1fa4ab22a5f54173cb20b0669b46c6d37dca2f53250fcfdafec57c"
        );

        let k3 = derive(
            &seed,
            &Path::parse("m/SLIP-0021/Authentication key").unwrap(),
        )
        .unwrap();
        assert_eq!(
            hex(&k3[..]),
            "68854ed30f522476cc30fd4d77ec25ac416c0c506986b230b250d058187d3b72"
        );
    }

    #[test]
    fn path_parsing_and_escaping() {
        let p = Path::parse(r"m/a\/b/c\\d/ trailing space ").unwrap();
        assert_eq!(p.labels(), &["a/b", r"c\d", " trailing space "]);
        assert_eq!(p.canonical(), r"m/a\/b/c\\d/ trailing space ");

        for bad in [
            "",
            "m",
            "m/",
            "polyseed/0",
            "/m/a",
            "m//a",
            "m/a//b",
            "m/a/",
            r"m/a\",
            r"m/a\nb",
            "m/a\nb",
            "m/a\0b",
            "m/a\x7fb",
        ] {
            assert!(Path::parse(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn seed_bounds_and_polyseed_storage_guard() {
        let path = Path::parse("m/polyseed/0").unwrap();
        assert!(derive(&[0u8; 15], &path).is_err());
        assert!(derive(&[0u8; 16], &path).is_ok());
        assert!(derive(&[0u8; 19], &path).is_ok());
        assert!(derive(&[0u8; 128], &path).is_ok());
        assert!(derive(&[0u8; 129], &path).is_err());

        let p = crate::polyseed::Polyseed::new(&[3u8; 19], 213, 5).unwrap();
        let store = p.to_storage();
        assert!(derive(&store[..], &path).is_err());

        let enc = crate::polyseed::Polyseed::new_encrypted(&[3u8; 19], 213, 21).unwrap();
        let enc_store = enc.to_storage();
        assert!(derive(&enc_store[..], &path).is_err());
    }
}
