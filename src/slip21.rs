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

/// Single step in a [`Path`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Standard SLIP-0021 child step (`HMAC-SHA512(Key = I_L, Data = 0x00 || label)`).
    Child(String),
    /// Re-root a fresh SLIP-0021 master tree from the current node's 32-byte
    /// output key `I_R` (`HMAC-SHA512(Key = "Symmetric key seed", Data = I_R)`),
    /// written `//m/` between non-empty segments (e.g. `m/ssh//m/laptop`).
    Reseed,
}

/// Validated SLIP-0021 derivation path.
///
/// - **Master path (`m/label1/label2/...`, `is_master() == true`):** starts from
///   a `16..=128`-byte master seed (`HMAC-SHA512("Symmetric key seed", S)`).
///   Bare `"m"` is rejected so the root node is never emitted accidentally.
/// - **Relative path (`./label1/label2/...`, `is_master() == false`):** starts
///   directly from a 32-byte SLIP-0021 chaining key `I_L` produced by
///   `--delegate`, so `derive(derive_chain(S, "m/a"), "./b") == derive(S, "m/a/b")`.
/// - **Nested master re-root (`...//m/...`):** `//m/` between non-empty segments
///   re-roots a fresh SLIP-0021 master node from the preceding node's 32-byte
///   output key `I_R` (`node[32..64]`), matching
///   `derive(derive(S, "m/a"), "m/b") == derive(S, "m/a//m/b")`.
/// - **Polyseed tail (`.../poly/<birthday>/<features>`):** any `"poly"` segment
///   must be followed by exactly two canonical decimal child segments:
///   `birthday` (`0..=1023`, no leading zeros) and `features` (`0..=7`).
///
/// `/` separates segments; `\/` and `\\` represent a literal `/` and `\` inside
/// a label. Empty segments (`//` not followed by `m/`) and ASCII control
/// characters (`0x00..=0x1f`, `0x7f`) are rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path {
    master: bool,
    steps: Vec<Step>,
}

fn hint_poly_birthday(b: &str) -> Option<u16> {
    if b == "now" {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs();
        return crate::polyseed::birthday_from_time(secs).ok();
    }
    if let Some(i) = b.strip_prefix("index:") {
        return crate::keys::decimal(i.as_bytes())
            .filter(|&n| n <= 1023)
            .map(|n| n as u16);
    }
    let mut p = b.split('-');
    match (p.next(), p.next(), p.next(), p.next()) {
        (Some(y), Some(m), None, None) => {
            crate::polyseed::birthday_from_month(y.parse().ok()?, m.parse().ok()?).ok()
        }
        (Some(y), Some(m), Some(d), None) => crate::polyseed::birthday_from_date(
            y.parse().ok()?,
            m.parse().ok()?,
            d.parse().ok()?,
        )
        .ok(),
        _ => None,
    }
}

fn validate_poly_tail(steps: &[Step]) -> Result<(), String> {
    let Some(pos) = steps
        .iter()
        .position(|st| matches!(st, Step::Child(l) if l == "poly"))
    else {
        return Ok(());
    };
    let rest = &steps[pos + 1..];
    let [Step::Child(b_str), Step::Child(f_str)] = rest else {
        return Err(
            "SLIP-0021 'poly' segment is reserved for the '.../poly/<birthday 0..1023>/<features 0..7>' tail \
             (e.g. m/0/poly/61/0)"
                .into(),
        );
    };
    let Some(bday) = crate::keys::decimal(b_str.as_bytes()).filter(|&n| n <= 1023) else {
        if let Some(idx) = hint_poly_birthday(b_str) {
            return Err(format!(
                "SLIP-0021 'poly' tail birthday must be canonical step index 0..1023 (for '{b_str}', use '{idx}', \
                 or pass the prefix to `sidecar polyseed encode --slip21 <PREFIX> --birthday {b_str}`)"
            ));
        }
        return Err(
            "SLIP-0021 'poly' tail birthday must be canonical step index 0..1023 (no leading zeros)"
                .into(),
        );
    };
    let _ = bday;
    if crate::keys::decimal(f_str.as_bytes())
        .filter(|&f| f <= 7)
        .is_none()
    {
        return Err(
            "SLIP-0021 'poly' tail features must be canonical 0..7 (no leading zeros)".into(),
        );
    }
    Ok(())
}

impl Path {
    pub fn parse(s: &str) -> Result<Path, String> {
        let p = Self::parse_prefix(s)?;
        if p.steps.is_empty() || matches!(p.steps.last(), Some(Step::Reseed)) {
            return Err(
                "SLIP-0021 path must include at least one label after 'm/' or './' (e.g. m/polyseed/0 or ./laptop)"
                    .into(),
            );
        }
        Ok(p)
    }

    /// Parse a SLIP-0021 path that may be the bare root (`m` / `.`) or end in
    /// `//m` (e.g. `m/xmr/0//m`), for use as a prefix expanded by
    /// [`Path::with_poly_tail`] (`polyseed encode --slip21 <PREFIX>`).
    pub fn parse_prefix(s: &str) -> Result<Path, String> {
        if s == "m" || s == "." {
            return Ok(Path {
                master: s == "m",
                steps: Vec::new(),
            });
        }
        let (master, rest) = if let Some(r) = s.strip_prefix("m/") {
            (true, r)
        } else if let Some(r) = s.strip_prefix("./") {
            (false, r)
        } else {
            return Err(
                "SLIP-0021 path must start with 'm/' (master seed) or './' (delegated chaining key)"
                    .into(),
            );
        };
        if rest.chars().any(|c| c.is_ascii_control()) {
            return Err("SLIP-0021 path must not contain ASCII control characters".into());
        }
        let mut steps = Vec::new();
        let mut cur = String::new();
        let mut chars = rest.chars().peekable();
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
                        return Err(
                            "SLIP-0021 path must not contain empty label segments (use '//m/' to re-root from I_R)"
                                .into(),
                        );
                    }
                    steps.push(Step::Child(std::mem::take(&mut cur)));
                    if chars.peek() == Some(&'/') {
                        chars.next();
                        if chars.next() != Some('m') {
                            return Err(
                                "SLIP-0021 path must not contain empty label segments (only '//m/<label>' is valid for nested master re-rooting)"
                                    .into(),
                            );
                        }
                        match chars.next() {
                            Some('/') => {
                                if matches!(chars.peek(), Some('/') | None) {
                                    return Err(
                                        "SLIP-0021 '//m/' reseed marker must be followed by a non-empty child label (e.g. 'm/a//m/b')"
                                            .into(),
                                    );
                                }
                            }
                            None => {
                                // Trailing `//m` is allowed only as a prefix for
                                // `with_poly_tail` (`polyseed encode --slip21`).
                            }
                            Some(_) => {
                                return Err(
                                    "SLIP-0021 path must not contain empty label segments (only '//m/<label>' is valid for nested master re-rooting)"
                                        .into(),
                                );
                            }
                        }
                        steps.push(Step::Reseed);
                    }
                }
                _ => cur.push(c),
            }
        }
        if !cur.is_empty() {
            steps.push(Step::Child(cur));
        } else if !matches!(steps.last(), Some(Step::Reseed)) {
            return Err("SLIP-0021 path must not contain empty label segments".into());
        }
        validate_poly_tail(&steps)?;
        Ok(Path { master, steps })
    }

    pub fn is_master(&self) -> bool {
        self.master
    }

    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    /// If `self` ends with the canonical `.../poly/<birthday>/<features>` tail,
    /// returns `(birthday, features)`.
    pub fn poly_tail(&self) -> Option<(u16, u8)> {
        let n = self.steps.len();
        if n < 3 {
            return None;
        }
        match &self.steps[n - 3..] {
            [Step::Child(tag), Step::Child(b), Step::Child(f)] if tag == "poly" => {
                let bday = crate::keys::decimal(b.as_bytes())? as u16;
                let feat = crate::keys::decimal(f.as_bytes())? as u8;
                Some((bday, feat))
            }
            _ => None,
        }
    }

    /// Append `/poly/<birthday>/<features>` to a non-`poly` prefix path.
    pub fn with_poly_tail(&self, birthday: u16, features: u8) -> Result<Path, String> {
        if self.poly_tail().is_some() {
            return Err("SLIP-0021 path already ends with a 'poly/<birthday>/<features>' tail".into());
        }
        if birthday > 1023 {
            return Err("Polyseed birthday index must be 0..=1023".into());
        }
        if features > 7 {
            return Err("Polyseed features must be 0..=7".into());
        }
        let mut steps = Vec::with_capacity(self.steps.len() + 3);
        steps.extend_from_slice(&self.steps);
        steps.push(Step::Child("poly".into()));
        steps.push(Step::Child(birthday.to_string()));
        steps.push(Step::Child(features.to_string()));
        Ok(Path {
            master: self.master,
            steps,
        })
    }

    /// Canonical path string (`m/...` for master paths, `./...` for relative
    /// chaining-key paths, `//m/` for nested `I_R` master re-roots, and `/` / `\`
    /// escaped inside labels).
    pub fn canonical(&self) -> String {
        let mut out = String::from(if self.master { "m" } else { "." });
        for step in &self.steps {
            out.push('/');
            match step {
                Step::Child(l) => {
                    for c in l.chars() {
                        if matches!(c, '/' | '\\') {
                            out.push('\\');
                        }
                        out.push(c);
                    }
                }
                Step::Reseed => out.push_str("/m"),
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

/// Re-root a 64-byte SLIP-0021 node `(I_L || I_R)` in place from its 32-byte
/// output key `I_R` (`HMAC-SHA512("Symmetric key seed", node[32..64])`).
fn step_reseed_raw(node: &mut [u8; 64]) -> Result<(), String> {
    if crate::polyseed::Polyseed::is_valid_storage(&node[32..64]) {
        return Err(
            "intermediate 32-byte SLIP-0021 output key collided with a Polyseed storage header"
                .into(),
        );
    }
    let mut next = Zeroizing::new([0u8; 64]);
    hmac_sha512_into(MASTER_HMAC_KEY, None, &node[32..64], &mut next);
    *node = *next;
    Ok(())
}

/// Walk `path` without an outer stack scrub.
fn derive_node_raw(input: &[u8], path: &Path) -> Result<Box<Zeroizing<[u8; 64]>>, String> {
    let mut node = if path.is_master() {
        master_node_raw(input)?
    } else {
        if input.len() != KEY_LEN {
            return Err(format!(
                "SLIP-0021 delegated chaining key is {} bytes; relative path '{}' requires exactly {KEY_LEN} bytes \
                 (use 'm/...' instead of './...' for a master seed)",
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
    for step in path.steps() {
        match step {
            Step::Child(label) => step_child_raw(&mut node, label),
            Step::Reseed => step_reseed_raw(&mut node)?,
        }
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

/// Derive a Polyseed record at a `.../poly/<birthday>/<features>` `path` from
/// `input` (master seed for `m/...` or 32-byte delegated chaining key for
/// `./...`): takes the first 19 bytes of the 32-byte SLIP-0021 output key `I_R`
/// at `path` and clears the top two bits of byte 18 (`secret[18] &= 0x3f`) to
/// form a canonical 150-bit secret.
pub fn derive_polyseed(input: &[u8], path: &Path) -> Result<crate::polyseed::Polyseed, String> {
    let Some((birthday, features)) = path.poly_tail() else {
        return Err(
            "SLIP-0021 Polyseed derivation requires a '.../poly/<birthday>/<features>' path"
                .into(),
        );
    };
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
        assert_eq!(
            p.steps(),
            &[
                Step::Child("a/b".into()),
                Step::Child(r"c\d".into()),
                Step::Child(" trailing space ".into()),
            ]
        );
        assert_eq!(p.canonical(), r"m/a\/b/c\\d/ trailing space ");

        let rel = Path::parse(r"./ssh/a\/b/laptop").unwrap();
        assert!(!rel.is_master());
        assert_eq!(
            rel.steps(),
            &[
                Step::Child("ssh".into()),
                Step::Child("a/b".into()),
                Step::Child("laptop".into()),
            ]
        );
        assert_eq!(rel.canonical(), r"./ssh/a\/b/laptop");

        let rel_m = Path::parse("./m/laptop").unwrap();
        assert!(!rel_m.is_master());
        assert_eq!(
            rel_m.steps(),
            &[Step::Child("m".into()), Step::Child("laptop".into())]
        );
        assert_eq!(rel_m.canonical(), "./m/laptop");
        assert_eq!(Path::parse(&rel_m.canonical()).unwrap(), rel_m);

        let lit_backslash_m = Path::parse(r"m/ssh/\\m/laptop").unwrap();
        assert_eq!(
            lit_backslash_m.steps(),
            &[
                Step::Child("ssh".into()),
                Step::Child(r"\m".into()),
                Step::Child("laptop".into()),
            ]
        );
        assert_eq!(lit_backslash_m.canonical(), r"m/ssh/\\m/laptop");
        assert_eq!(
            Path::parse(&lit_backslash_m.canonical()).unwrap(),
            lit_backslash_m
        );

        let lit_slash_m = Path::parse(r"m/ssh/\/m/laptop").unwrap();
        assert_eq!(
            lit_slash_m.steps(),
            &[
                Step::Child("ssh".into()),
                Step::Child("/m".into()),
                Step::Child("laptop".into()),
            ]
        );
        assert_eq!(lit_slash_m.canonical(), r"m/ssh/\/m/laptop");
        assert_eq!(Path::parse(&lit_slash_m.canonical()).unwrap(), lit_slash_m);

        let reseed = Path::parse("m/ssh//m/ops/laptop//m/sub").unwrap();
        assert!(reseed.is_master());
        assert_eq!(
            reseed.steps(),
            &[
                Step::Child("ssh".into()),
                Step::Reseed,
                Step::Child("ops".into()),
                Step::Child("laptop".into()),
                Step::Reseed,
                Step::Child("sub".into()),
            ]
        );
        assert_eq!(reseed.canonical(), "m/ssh//m/ops/laptop//m/sub");
        assert_eq!(Path::parse(&reseed.canonical()).unwrap(), reseed);

        let rel_reseed = Path::parse("./ssh//m/laptop").unwrap();
        assert!(!rel_reseed.is_master());
        assert_eq!(
            rel_reseed.steps(),
            &[
                Step::Child("ssh".into()),
                Step::Reseed,
                Step::Child("laptop".into()),
            ]
        );
        assert_eq!(rel_reseed.canonical(), "./ssh//m/laptop");
        assert_eq!(Path::parse(&rel_reseed.canonical()).unwrap(), rel_reseed);

        // Escaped `\/` directly adjacent to `//m/` stays unambiguous:
        let esc_reseed = Path::parse(r"m/a\/b//m/\/m/c").unwrap();
        assert_eq!(
            esc_reseed.steps(),
            &[
                Step::Child("a/b".into()),
                Step::Reseed,
                Step::Child("/m".into()),
                Step::Child("c".into()),
            ]
        );
        assert_eq!(Path::parse(&esc_reseed.canonical()).unwrap(), esc_reseed);

        let rel_dot = Path::parse("././laptop").unwrap();
        assert!(!rel_dot.is_master());
        assert_eq!(
            rel_dot.steps(),
            &[Step::Child(".".into()), Step::Child("laptop".into())]
        );
        assert_eq!(rel_dot.poly_tail(), None);

        // Canonical `.../poly/<birthday>/<features>` tail:
        let poly_root = Path::parse("m/poly/0/0").unwrap();
        assert_eq!(poly_root.poly_tail(), Some((0, 0)));
        let poly_pref = Path::parse("m/0/poly/1023/7").unwrap();
        assert_eq!(poly_pref.poly_tail(), Some((1023, 7)));
        let poly_rel = Path::parse("./wallet0/poly/51/3").unwrap();
        assert_eq!(poly_rel.poly_tail(), Some((51, 3)));
        let poly_reseed = Path::parse("m/ssh//m/0/poly/61/0").unwrap();
        assert_eq!(poly_reseed.poly_tail(), Some((61, 0)));
        assert_eq!(
            Path::parse("m/0").unwrap().with_poly_tail(51, 3).unwrap(),
            Path::parse("m/0/poly/51/3").unwrap()
        );
        assert!(poly_pref.with_poly_tail(51, 0).is_err());

        // Bare-root / trailing `//m` prefixes (`polyseed encode --slip21 <PREFIX> --birthday ...`)
        // expand to the same paths accepted by `slip21 --path`:
        for (prefix, expanded) in [
            ("m", "m/poly/61/0"),
            (".", "./poly/61/0"),
            ("m/xmr/0//m", "m/xmr/0//m/poly/61/0"),
            ("./xmr/0//m", "./xmr/0//m/poly/61/0"),
        ] {
            let p = Path::parse_prefix(prefix).unwrap();
            assert_eq!(p.poly_tail(), None);
            assert_eq!(p.canonical(), prefix);
            assert_eq!(p.with_poly_tail(61, 0).unwrap().canonical(), expanded);
            assert_eq!(
                p.with_poly_tail(61, 0).unwrap(),
                Path::parse(expanded).unwrap()
            );
        }
        assert!(Path::parse("m").is_err());
        assert!(Path::parse(".").is_err());
        assert!(Path::parse("m/xmr/0//m").is_err());
        for bad_prefix in ["m/", "./", "m//m", "./a//m//", "m/a//m//m", "m/a//m//m/"] {
            assert!(
                Path::parse_prefix(bad_prefix).is_err(),
                "expected error for prefix {bad_prefix:?}"
            );
        }

        // Helpful computed index hint when a human date is passed inside a `poly` path:
        let hint_err = Path::parse("m/0/poly/2026-12/0").unwrap_err();
        assert!(hint_err.contains("use '61'"), "{hint_err}");

        for bad in [
            "",
            "m",
            ".",
            "m/",
            "./",
            "laptop",
            "polyseed/0",
            "/m/a",
            "//m/a",
            "/laptop",
            "m//a",
            "m//m",
            "m//m/",
            "m//m/a",
            ".//a",
            ".//m/a",
            "m/a//b",
            "./a//b",
            "m/a//m",
            "m/a//m/",
            "./a//m",
            "./a//m/",
            "m/a//m//b",
            "m/a//m//m/b",
            "m/a///m/b",
            "m/a//ma/b",
            r"m/a//m\/b",
            "m/a/",
            "./a/",
            r"m/a\",
            r"./a\",
            r"m/a/\m/b",
            r"./\m",
            r"m/a\nb",
            "m/a\nb",
            "m/a\0b",
            "m/a\x7fb",
            "m/poly",
            "m/poly/61",
            "m/poly/61/0/extra",
            "m/0/poly/61/0/extra",
            "m/poly/61//m/0",
            "m/0/poly/061/0",
            "m/0/poly/1024/0",
            "m/0/poly/61/8",
            "m/0/poly/61/00",
            "m/0/poly/2026-12/0",
            "m/0/poly/now/0",
            "m/poly/0/0/poly/0/0",
        ] {
            assert!(Path::parse(bad).is_err(), "expected error for {bad:?}");
        }
    }

    #[test]
    fn reseed_matches_nested_master_derivation() {
        let seed = unhex("98ea6e4f216f2fb4b69fff9b3a44842c38686ca685f3f55dc48c5d3fb1107be4");
        let ssh_ir = derive(&seed, &Path::parse("m/ssh").unwrap()).unwrap();
        assert_eq!(
            hex(&ssh_ir[..]),
            "137b3ad618030df8ec0d3dba881ab40179da8d681ee0ca3484bffd6776576dc9"
        );
        let piped = derive(&ssh_ir[..], &Path::parse("m/ops/laptop").unwrap()).unwrap();
        assert_eq!(
            hex(&piped[..]),
            "c1c3921c1ad7b1f2c5f0694464681f5b5e4201b23536668c2c720b516f8133f9"
        );
        let inline = derive(&seed, &Path::parse("m/ssh//m/ops/laptop").unwrap()).unwrap();
        assert_eq!(&inline[..], &piped[..]);

        // Distinct from standard child steps `m/ssh/m/ops/laptop` and `m/ssh/\/m/ops/laptop`:
        let child_m = derive(&seed, &Path::parse("m/ssh/m/ops/laptop").unwrap()).unwrap();
        let child_lit = derive(&seed, &Path::parse(r"m/ssh/\/m/ops/laptop").unwrap()).unwrap();
        assert_ne!(&inline[..], &child_m[..]);
        assert_ne!(&inline[..], &child_lit[..]);

        // Multi-hop reseed (`m/ssh//m/ops/laptop//m/sub`) and `--delegate` after `//m/`:
        let want_chain = derive_chain(&piped[..], &Path::parse("m/sub").unwrap()).unwrap();
        let got_chain =
            derive_chain(&seed, &Path::parse("m/ssh//m/ops/laptop//m/sub").unwrap()).unwrap();
        assert_eq!(&got_chain[..], &want_chain[..]);

        // Relative path followed by `//m/` (`./ssh//m/ops/laptop` from `m/team`'s `I_L`):
        let team_il = derive_chain(&seed, &Path::parse("m/team").unwrap()).unwrap();
        let rel_inline = derive(&team_il[..], &Path::parse("./ssh//m/ops/laptop").unwrap()).unwrap();
        let full_inline =
            derive(&seed, &Path::parse("m/team/ssh//m/ops/laptop").unwrap()).unwrap();
        assert_eq!(&rel_inline[..], &full_inline[..]);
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
        let delegated = derive(&ssh_chain[..], &Path::parse("./laptop").unwrap()).unwrap();
        assert_eq!(&delegated[..], &direct[..]);

        // Multi-hop delegation (`m/a` -> `./b` -> `./c` == `m/a/b/c`):
        let full3 = derive(&seed, &Path::parse("m/a/b/c").unwrap()).unwrap();
        let c1 = derive_chain(&seed, &Path::parse("m/a").unwrap()).unwrap();
        let c2 = derive_chain(&c1[..], &Path::parse("./b").unwrap()).unwrap();
        let leaf3 = derive(&c2[..], &Path::parse("./c").unwrap()).unwrap();
        assert_eq!(&leaf3[..], &full3[..]);

        // Official SLIP-0021 vector via delegation (`m/SLIP-0021` -> `./Master encryption key`):
        let s_vec = unhex("000102030405060708090a0b0c0d0e0f");
        let chain_vec = derive_chain(&s_vec, &Path::parse("m/SLIP-0021").unwrap()).unwrap();
        let enc_vec = derive(
            &chain_vec[..],
            &Path::parse("./Master encryption key").unwrap(),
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
        let rel = Path::parse("./polyseed/0").unwrap();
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
