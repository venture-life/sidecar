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

/// Validated SLIP-0021 derivation path.
///
/// - **Master path (`m/label1/label2/...`, `is_master() == true`):** starts from
///   a `16..=128`-byte master seed (`HMAC-SHA512("Symmetric key seed", S)`).
///   Bare `"m"` is rejected so the root node is never emitted accidentally.
/// - **Relative path (`label1/label2/...`, no leading `m/`, `is_master() == false`):**
///   starts directly from a 32-byte SLIP-0021 chaining key `I_L` produced by
///   `--delegate`, so `derive_from_chain(derive_chain(S, "m/a"), "b") == derive(S, "m/a/b")`.
///
/// `/` separates segments; `\/` and `\\` represent a literal `/` and `\` inside
/// a label. If the first label of a relative path is literally `"m"`, write
/// `\m` (`\m/...`) to distinguish it from the master prefix `m/`. Empty
/// segments and ASCII control characters (`0x00..=0x1f`, `0x7f`) are rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    master: bool,
    labels: Vec<String>,
}

impl Path {
    pub fn parse(s: &str) -> Result<Path, String> {
        if s.is_empty() {
            return Err(
                "SLIP-0021 path must not be empty (use m/label... for a master seed, or label... for a delegated chaining key)"
                    .into(),
            );
        }
        if s == "m" {
            return Err(
                "SLIP-0021 master path must include at least one label after 'm/' (e.g. m/polyseed/0)"
                    .into(),
            );
        }
        if s.starts_with('/') {
            return Err("SLIP-0021 path must not start with '/'".into());
        }
        let (master, rest) = match s.strip_prefix("m/") {
            Some(r) => (true, r),
            None => (false, s),
        };
        if rest.chars().any(|c| c.is_ascii_control()) {
            return Err("SLIP-0021 path must not contain ASCII control characters".into());
        }
        let mut labels = Vec::new();
        let mut cur = String::new();
        let mut chars = rest.chars();
        let mut at_first_char = !master;
        while let Some(c) = chars.next() {
            let first = at_first_char;
            at_first_char = false;
            match c {
                '\\' => match chars.next() {
                    Some(esc @ ('/' | '\\')) => cur.push(esc),
                    Some('m') if first => cur.push('m'),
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
        Ok(Path { master, labels })
    }

    pub fn is_master(&self) -> bool {
        self.master
    }

    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    /// Canonical path string (`m/...` for master paths, relative `...` for
    /// chaining-key paths, with `/`, `\`, and leading literal `m` escaped).
    pub fn canonical(&self) -> String {
        let mut out = String::new();
        if self.master {
            out.push('m');
        }
        for (idx, l) in self.labels.iter().enumerate() {
            if self.master || idx > 0 {
                out.push('/');
            }
            if !self.master && idx == 0 && l == "m" {
                out.push_str(r"\m");
                continue;
            }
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

/// Compute the 64-byte SLIP-0021 master node `(I_L || I_R)` from `seed`
/// (`16..=128` bytes), without an outer stack scrub.
fn master_node_raw(seed: &[u8]) -> Result<Box<Zeroizing<[u8; 64]>>, String> {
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
    let mut node = Box::new(Zeroizing::new([0u8; 64]));
    hmac_sha512_into(MASTER_HMAC_KEY, None, seed, &mut node);
    Ok(node)
}

/// Derive the 64-byte SLIP-0021 master node `(I_L || I_R)` from `seed`
/// (`16..=128` bytes). Rejects 32-byte `polyseed_store` blobs to prevent
/// mistaking a leaf Polyseed backup for a master seed.
pub fn master_node(seed: &[u8]) -> Result<Box<Zeroizing<[u8; 64]>>, String> {
    crate::scrubbed(|| master_node_raw(seed))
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

/// Walk `path` without an outer stack scrub.
fn derive_node_raw(input: &[u8], path: &Path) -> Result<Box<Zeroizing<[u8; 64]>>, String> {
    let mut node = if path.is_master() {
        master_node_raw(input)?
    } else {
        if input.len() != KEY_LEN {
            return Err(format!(
                "SLIP-0021 delegated chaining key is {} bytes; relative path '{}' requires exactly {KEY_LEN} bytes \
                 (or prefix the path with 'm/' to derive from a master seed)",
                input.len(),
                path.canonical()
            ));
        }
        if crate::polyseed::Polyseed::is_valid_storage(input) {
            return Err(
                "32-byte input is a Polyseed storage record, not a SLIP-0021 chaining key".into(),
            );
        }
        let mut node = Box::new(Zeroizing::new([0u8; 64]));
        node[..KEY_LEN].copy_from_slice(input);
        node
    };
    for label in path.labels() {
        step_child_raw(&mut node, label);
    }
    Ok(node)
}

/// Walk `path` from either a `16..=128`-byte master seed (`path.is_master()`)
/// or a 32-byte delegated chaining key `I_L` (`!path.is_master()`), returning
/// the final 64-byte SLIP-0021 node `(I_L || I_R)`.
pub fn derive_node(input: &[u8], path: &Path) -> Result<Box<Zeroizing<[u8; 64]>>, String> {
    crate::scrubbed(|| derive_node_raw(input, path))
}

/// Derive the 32-byte SLIP-0021 symmetric output key `I_R` (`node[32..64]`) at
/// `path` from `input` (a master seed when `path.is_master()`, or a 32-byte
/// delegated chaining key when `!path.is_master()`).
pub fn derive(input: &[u8], path: &Path) -> Result<Box<Zeroizing<[u8; KEY_LEN]>>, String> {
    crate::scrubbed(|| {
        let node = derive_node_raw(input, path)?;
        let mut key = Box::new(Zeroizing::new([0u8; KEY_LEN]));
        key.copy_from_slice(&node[32..64]);
        Ok(key)
    })
}

/// Derive the 32-byte SLIP-0021 chaining key `I_L` (`node[0..32]`) at `path`
/// for subtree delegation (`--delegate`). Any descendant derived from this
/// chaining key via a relative path matches deriving the full path from the
/// ancestor (`derive(derive_chain(S, "m/a"), "b/c") == derive(S, "m/a/b/c")`).
pub fn derive_chain(input: &[u8], path: &Path) -> Result<Box<Zeroizing<[u8; KEY_LEN]>>, String> {
    crate::scrubbed(|| {
        let node = derive_node_raw(input, path)?;
        let mut chain = Box::new(Zeroizing::new([0u8; KEY_LEN]));
        chain.copy_from_slice(&node[..32]);
        Ok(chain)
    })
}

/// Derive a Polyseed record at `path` from `input` (master seed for `m/...` or
/// 32-byte delegated chaining key for a relative path): takes the first 19
/// bytes of the 32-byte SLIP-0021 output key at `path` and clears the top two
/// bits of byte 18 (`secret[18] &= 0x3f`) to form a canonical 150-bit secret.
pub fn derive_polyseed(
    input: &[u8],
    path: &Path,
    birthday: u16,
    features: u8,
) -> Result<crate::polyseed::Polyseed, String> {
    crate::scrubbed(|| {
        let node = derive_node_raw(input, path)?;
        let mut raw = Box::new(Zeroizing::new([0u8; crate::polyseed::SECRET_LEN]));
        raw.copy_from_slice(&node[32..32 + crate::polyseed::SECRET_LEN]);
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
        assert!(p.is_master());
        assert_eq!(p.labels(), &["a/b", r"c\d", " trailing space "]);
        assert_eq!(p.canonical(), r"m/a\/b/c\\d/ trailing space ");

        let rel = Path::parse(r"ssh/a\/b/laptop").unwrap();
        assert!(!rel.is_master());
        assert_eq!(rel.labels(), &["ssh", "a/b", "laptop"]);
        assert_eq!(rel.canonical(), r"ssh/a\/b/laptop");

        let rel_m = Path::parse(r"\m/laptop").unwrap();
        assert!(!rel_m.is_master());
        assert_eq!(rel_m.labels(), &["m", "laptop"]);
        assert_eq!(rel_m.canonical(), r"\m/laptop");
        assert_eq!(Path::parse(&rel_m.canonical()).unwrap(), rel_m);

        let rel_single_m = Path::parse(r"\m").unwrap();
        assert!(!rel_single_m.is_master());
        assert_eq!(rel_single_m.labels(), &["m"]);
        assert_eq!(rel_single_m.canonical(), r"\m");

        for bad in [
            "", "m", "m/", "/m/a", "/laptop", "m//a", "a//b", "m/a//b", "m/a/", "a/", r"m/a\",
            r"a\", r"m/\m", r"a/\m", r"m/a\nb", "m/a\nb", "m/a\0b", "m/a\x7fb",
        ] {
            assert!(Path::parse(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn delegation_matches_full_master_path() {
        let seed = unhex("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824");
        let direct = derive(&seed, &Path::parse("m/ssh/laptop").unwrap()).unwrap();
        assert_eq!(
            hex(&direct[..]),
            "adc5f00e55db5a8262158ba6cc5a90497ed42a1b9249c0f01a7ca22308fabab5"
        );
        let ssh_chain = derive_chain(&seed, &Path::parse("m/ssh").unwrap()).unwrap();
        let ssh_output = derive(&seed, &Path::parse("m/ssh").unwrap()).unwrap();
        assert_ne!(&ssh_chain[..], &ssh_output[..]);
        let delegated = derive(&ssh_chain[..], &Path::parse("laptop").unwrap()).unwrap();
        assert_eq!(&delegated[..], &direct[..]);

        // Multi-hop delegation (`m/a` -> `b` -> `c` == `m/a/b/c`):
        let full3 = derive(&seed, &Path::parse("m/a/b/c").unwrap()).unwrap();
        let c1 = derive_chain(&seed, &Path::parse("m/a").unwrap()).unwrap();
        let c2 = derive_chain(&c1[..], &Path::parse("b").unwrap()).unwrap();
        let leaf3 = derive(&c2[..], &Path::parse("c").unwrap()).unwrap();
        assert_eq!(&leaf3[..], &full3[..]);

        // Official SLIP-0021 vector via delegation (`m/SLIP-0021` -> `Master encryption key`):
        let s_vec = unhex("000102030405060708090a0b0c0d0e0f");
        let chain_vec = derive_chain(&s_vec, &Path::parse("m/SLIP-0021").unwrap()).unwrap();
        let enc_vec = derive(
            &chain_vec[..],
            &Path::parse("Master encryption key").unwrap(),
        )
        .unwrap();
        assert_eq!(
            hex(&enc_vec[..]),
            "6e7738df0e1fa4ab22a5f54173cb20b0669b46c6d37dca2f53250fcfdafec57c"
        );
    }

    #[test]
    fn seed_bounds_and_polyseed_storage_guard() {
        let path = Path::parse("m/polyseed/0").unwrap();
        let rel = Path::parse("polyseed/0").unwrap();
        assert!(derive(&[0u8; 15], &path).is_err());
        assert!(derive(&[0u8; 16], &path).is_ok());
        assert!(derive(&[0u8; 19], &path).is_ok());
        assert!(derive(&[0u8; 128], &path).is_ok());
        assert!(derive(&[0u8; 129], &path).is_err());

        // Relative path requires an exact 32-byte chaining key:
        assert!(derive(&[0u8; 16], &rel).is_err());
        assert!(derive(&[0u8; 32], &rel).is_ok());
        assert!(derive(&[0u8; 64], &rel).is_err());

        let p = crate::polyseed::Polyseed::new(&[3u8; 19], 213, 5).unwrap();
        let store = p.to_storage();
        assert!(derive(&store[..], &path).is_err());
        assert!(derive(&store[..], &rel).is_err());

        let enc = crate::polyseed::Polyseed::new_encrypted(&[3u8; 19], 213, 21).unwrap();
        let enc_store = enc.to_storage();
        assert!(derive(&enc_store[..], &path).is_err());
        assert!(derive(&enc_store[..], &rel).is_err());
    }
}
