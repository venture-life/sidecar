//! SLIP-0039 Shamir shares (<https://github.com/satoshilabs/slips/blob/master/slip-0039.md>).
//!
//! [`generate`] makes a single-group T-of-N set, [`generate_groups`]
//! handles general group thresholds, and [`Collector`] gathers typed shares
//! and recovers the master secret. The CLI defaults to an empty SLIP-39
//! passphrase and can prompt for one; text passphrases are NFKD-normalized
//! there. [`passphrase_from_master`] provides lowercase-hex output.
//!
//! Secrets (share values, group shares, EMS, master secret) live in
//! `Zeroizing` buffers; field arithmetic uses no secret-indexed tables.

use hmac::{Hmac, KeyInit, Mac};
use rand::Rng as _;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

/// The SLIP-39 wordlist (1024 words, MIT, SatoshiLabs).
const WORDLIST: &str = include_str!("wordlist/slip39.txt");

fn words() -> &'static [&'static str] {
    use std::sync::OnceLock;
    static W: OnceLock<Vec<&'static str>> = OnceLock::new();
    W.get_or_init(|| WORDLIST.lines().collect())
}

/// Iteration exponent for new shares: 2500·2^e PBKDF2 iterations per
/// Feistel round (the reference implementation's default; e = 1 → 5000).
pub const ITERATION_EXP: u8 = 1;
/// Master secret length for new shares: 128 bits (20-word shares).
pub const SECRET_LEN: usize = 16;
/// Maximum SLIP-39 secret length (even `16..=128` bytes).
pub const MAX_SECRET_LEN: usize = 128;
/// Maximum `--dice` secret length (`SHA-512` output, even `16..=64` bytes).
pub const MAX_DICE_BYTES: usize = 64;

/// Minimum six-sided-dice rolls required for `len` bytes (`50` rolls per `16`
/// bytes, i.e. `ceil(len * 50 / 16)`, providing `>= 8.07` bits of `log2(6)`
/// entropy per output byte).
pub const fn min_dice_rolls(len: usize) -> usize {
    (len * 25).div_ceil(8)
}

/// Hash six-sided-dice rolls into an even `16..=64`-byte SLIP-39 secret.
/// ASCII whitespace is ignored; the exact preimage is
/// `SHA-512("sidecar-slip39-dice-v1\0" || canonical_roll_digits)[..len]`.
pub fn secret_from_dice(input: &str, len: usize) -> Res<Zeroizing<Vec<u8>>> {
    if !(SECRET_LEN..=MAX_DICE_BYTES).contains(&len) || !len.is_multiple_of(2) {
        return Err(format!(
            "SLIP-39 dice secret length must be an even number in {SECRET_LEN}..={MAX_DICE_BYTES} bytes (got {len})"
        ));
    }
    crate::scrubbed(|| {
        use sha2::Digest;
        let min_rolls = min_dice_rolls(len);
        let mut rolls = Zeroizing::new(Vec::with_capacity(input.len()));
        for c in input.bytes().filter(|c| !c.is_ascii_whitespace()) {
            if !(b'1'..=b'6').contains(&c) {
                return Err("SLIP-39 dice: only digits 1 to 6 and whitespace".into());
            }
            rolls.push(c);
        }
        if rolls.len() < min_rolls {
            return Err(format!(
                "SLIP-39 dice: {} rolls; at least {min_rolls} required for {len} bytes ({} bits)",
                rolls.len(),
                len * 8
            ));
        }
        let mut digest = Box::new(Zeroizing::new([0u8; 64]));
        let mut h = Sha512::new();
        h.update(b"sidecar-slip39-dice-v1\0");
        h.update(&rolls[..]);
        h.finalize_into((&mut **digest).into());
        Ok(Zeroizing::new(digest[..len].to_vec()))
    })
}

const RADIX_BITS: usize = 10;
const ID_EXP_WORDS: usize = 2; // id(15) + ext(1) + e(4) = 20 bits
const META_WORDS: usize = 4; // ... + GI, Gt, g, I, t = 40 bits
const CHECKSUM_WORDS: usize = 3;
const MIN_WORDS: usize = META_WORDS + CHECKSUM_WORDS + 13; // 128-bit value: 130 bits
const DIGEST_INDEX: u8 = 254;
const SECRET_INDEX: u8 = 255;

type Res<T> = Result<T, String>;

// ---------------------------------------------------------------- GF(256)

/// Multiply in GF(2^8) mod x^8+x^4+x^3+x+1 (AES), branch-free.
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    for _ in 0..8 {
        r ^= a & 0u8.wrapping_sub(b & 1);
        let hi = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1b & hi);
        b >>= 1;
    }
    r
}

/// Inverse via a^254 (a != 0).
fn ginv(a: u8) -> u8 {
    let mut r = 1u8;
    let mut p = a;
    let mut e = 254u8;
    while e > 0 {
        if e & 1 == 1 {
            r = gmul(r, p);
        }
        p = gmul(p, p);
        e >>= 1;
    }
    r
}

/// Lagrange interpolation at `x` over byte vectors of equal length.
fn interpolate(x: u8, pts: &[(u8, &[u8])]) -> Res<Zeroizing<Vec<u8>>> {
    let n = pts.first().map(|p| p.1.len()).ok_or("no points")?;
    if pts.iter().any(|p| p.1.len() != n) {
        return Err("share values differ in length".into());
    }
    for (i, a) in pts.iter().enumerate() {
        if pts[..i].iter().any(|b| b.0 == a.0) {
            return Err("duplicate share index".into());
        }
    }
    if let Some(p) = pts.iter().find(|p| p.0 == x) {
        return Ok(Zeroizing::new(p.1.to_vec()));
    }
    let mut out = Zeroizing::new(vec![0u8; n]);
    for (i, (xi, yi)) in pts.iter().enumerate() {
        // basis_i(x) = prod_{j!=i} (x - xj) / (xi - xj); minus is xor
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, (xj, _)) in pts.iter().enumerate() {
            if i != j {
                num = gmul(num, x ^ xj);
                den = gmul(den, xi ^ xj);
            }
        }
        let basis = gmul(num, ginv(den));
        for (o, y) in out.iter_mut().zip(yi.iter()) {
            *o ^= gmul(*y, basis);
        }
    }
    Ok(out)
}

// ------------------------------------------------------- split / recover

fn hmac_digest(key: &[u8], msg: &[u8]) -> Zeroizing<[u8; 32]> {
    use hmac::digest::FixedOutput;
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("hmac takes any key");
    m.update(msg);
    let mut out = Zeroizing::new([0u8; 32]);
    m.finalize_into((&mut out[..]).try_into().expect("32 bytes"));
    out
}

fn split_secret(t: u8, n: u8, s: &[u8]) -> Res<Vec<Zeroizing<Vec<u8>>>> {
    if !(1..=n).contains(&t) || n > 16 {
        return Err(format!("need 1 <= threshold <= count <= 16, got {t}/{n}"));
    }
    if t == 1 {
        return Ok((0..n).map(|_| Zeroizing::new(s.to_vec())).collect());
    }
    let len = s.len();
    let mut rng = crate::csprng().map_err(|e| e.to_string())?;
    let mut d = Zeroizing::new(vec![0u8; len]);
    rng.fill_bytes(&mut d[4..]);
    let dig = hmac_digest(&d[4..], s);
    d[..4].copy_from_slice(&dig[..4]);
    let mut base: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    for _ in 0..t - 2 {
        let mut y = Zeroizing::new(vec![0u8; len]);
        rng.fill_bytes(&mut y);
        base.push(y);
    }
    let mut pts: Vec<(u8, &[u8])> = base
        .iter()
        .enumerate()
        .map(|(i, y)| (i as u8, &y[..]))
        .collect();
    pts.push((DIGEST_INDEX, &d));
    pts.push((SECRET_INDEX, s));
    let mut out: Vec<Zeroizing<Vec<u8>>> =
        base.iter().map(|y| Zeroizing::new(y.to_vec())).collect();
    for i in t - 2..n {
        out.push(interpolate(i, &pts)?);
    }
    Ok(out)
}

fn recover_secret(t: u8, pts: &[(u8, &[u8])]) -> Res<Zeroizing<Vec<u8>>> {
    if t == 1 {
        return Ok(Zeroizing::new(pts.first().ok_or("no shares")?.1.to_vec()));
    }
    let s = interpolate(SECRET_INDEX, pts)?;
    let d = interpolate(DIGEST_INDEX, pts)?;
    let dig = hmac_digest(&d[4..], &s);
    if dig[..4] != d[..4] {
        return Err(
            "the shares don't combine (digest mismatch): one was altered, or they come from \
             different sets"
                .into(),
        );
    }
    Ok(s)
}

// ------------------------------------------------------------ encryption

/// PBKDF2-HMAC-SHA256 (`out.len() <= 64`, up to two 32-byte blocks).
fn pbkdf2_into(password: &[u8], salt: &[u8], iters: u32, out: &mut [u8]) {
    use hmac::digest::FixedOutput;
    let base = <Hmac<Sha256> as KeyInit>::new_from_slice(password).expect("hmac takes any key");
    let mut u = Zeroizing::new([0u8; 32]);
    let mut acc = Zeroizing::new([0u8; 32]);
    for (block_idx, chunk) in out.chunks_mut(32).enumerate() {
        let block_num = (block_idx as u32) + 1;
        let mut m = base.clone();
        m.update(salt);
        m.update(&block_num.to_be_bytes());
        m.finalize_into((&mut *u).into());
        *acc = *u;
        for _ in 1..iters {
            let mut m = base.clone();
            m.update(&u[..]);
            m.finalize_into((&mut *u).into());
            for (a, b) in acc.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        chunk.copy_from_slice(&acc[..chunk.len()]);
    }
}

fn feistel(
    input: &[u8],
    passphrase: &[u8],
    e: u8,
    id: u16,
    ext: bool,
    decrypt: bool,
) -> Zeroizing<Vec<u8>> {
    let h = input.len() / 2;
    let mut l = Zeroizing::new(input[..h].to_vec());
    let mut r = Zeroizing::new(input[h..].to_vec());
    let mut salt = Zeroizing::new(Vec::with_capacity(8 + h));
    if !ext {
        salt.extend_from_slice(b"shamir");
        salt.extend_from_slice(&id.to_be_bytes());
    }
    let prefix = salt.len();
    let salt_cap = salt.capacity();
    let mut pw = Zeroizing::new(Vec::with_capacity(1 + passphrase.len()));
    let iters = 2500u32 << e;
    let mut f = Zeroizing::new(vec![0u8; h]);
    for step in 0..4u8 {
        let i = if decrypt { 3 - step } else { step };
        pw.clear();
        pw.push(i);
        pw.extend_from_slice(passphrase);
        salt.truncate(prefix);
        salt.extend_from_slice(&r);
        debug_assert_eq!(salt.capacity(), salt_cap);
        pbkdf2_into(&pw, &salt, iters, &mut f);
        for (a, b) in l.iter_mut().zip(f.iter()) {
            *a ^= b;
        }
        std::mem::swap(&mut l, &mut r);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(input.len()));
    out.extend_from_slice(&r);
    out.extend_from_slice(&l);
    out
}

// --------------------------------------------------------------- checksum

fn polymod_step(chk: u32, v: u32) -> u32 {
    const GEN: [u32; 10] = [
        0xe0e040, 0x1c1c080, 0x3838100, 0x7070200, 0xe0e0009, 0x1c0c2412, 0x38086c24, 0x3090fc48,
        0x21b1f890, 0x3f3f120,
    ];
    let b = chk >> 20;
    let mut chk = ((chk & 0xfffff) << 10) ^ v;
    for (i, &g) in GEN.iter().enumerate() {
        if (b >> i) & 1 == 1 {
            chk ^= g;
        }
    }
    chk
}

fn polymod(values: impl IntoIterator<Item = u32>) -> u32 {
    values.into_iter().fold(1u32, polymod_step)
}

fn customization(ext: bool) -> &'static [u8] {
    if ext {
        b"shamir_extendable"
    } else {
        b"shamir"
    }
}

fn checksum_ok(ext: bool, data: &[u16]) -> bool {
    let cs = customization(ext).iter().map(|&c| u32::from(c));
    polymod(cs.chain(data.iter().map(|&w| u32::from(w)))) == 1
}

fn create_checksum(ext: bool, data: &[u16]) -> [u16; 3] {
    let cs = customization(ext).iter().map(|&c| u32::from(c));
    let pm = polymod(
        cs.chain(data.iter().map(|&w| u32::from(w)))
            .chain([0, 0, 0]),
    ) ^ 1;
    [0, 1, 2].map(|i| ((pm >> (10 * (2 - i))) & 1023) as u16)
}

/// Structural check on decoded SLIP-39 word indices (`idx.len() >= MIN_WORDS`).
fn valid_indices(idx: &[u16]) -> bool {
    if idx.len() < MIN_WORDS {
        return false;
    }
    let ext = (idx[1] >> 4) & 1 == 1;
    if !checksum_ok(ext, idx) {
        return false;
    }
    let m = (u32::from(idx[2]) << 10) | u32::from(idx[3]);
    let gt = ((m >> 12) & 0xf) + 1;
    let g = ((m >> 8) & 0xf) + 1;
    if gt > g {
        return false;
    }
    let vwords = &idx[META_WORDS..idx.len() - CHECKSUM_WORDS];
    let bits = vwords.len() * RADIX_BITS;
    let pad = bits % 16;
    if pad > 8 || (bits / 8) < 16 || !(bits / 8).is_multiple_of(2) {
        return false;
    }
    // leading `pad` bits live in the top of `vwords[0]` (pad <= 8 < 10)
    pad == 0 || (vwords[0] >> (RADIX_BITS - pad)) == 0
}

/// Locate the 1-based word position of a SINGLE mistyped word when all
/// words are valid SLIP-39 words (`idx.len() >= MIN_WORDS`), or `None`
/// if more than one word is wrong (e.g. two swapped words). RS1024
/// detects up to 3 word errors, so a single-word solution is unique;
/// never reveals the word itself.
fn locate_single_error(idx: &[u16]) -> Option<usize> {
    let n = idx.len();
    let mut trial = Zeroizing::new(idx.to_vec());
    // Words 0..2: word 1 holds `ext`, which selects the customization
    // prefix (non-linear there), so check directly.
    for i in 0..2 {
        for d in 1..1024u16 {
            trial[i] = idx[i] ^ d;
            if valid_indices(&trial) {
                return Some(i + 1);
            }
        }
        trial[i] = idx[i];
    }
    // Words 2..n: `ext` is fixed, RS1024 is GF(2)-linear; compute the
    // 10-bit syndrome basis for each distance from the end.
    let ext = (idx[1] >> 4) & 1 == 1;
    let cs = customization(ext).iter().map(|&c| u32::from(c));
    let res = polymod(cs.chain(idx.iter().map(|&w| u32::from(w)))) ^ 1;
    if res == 0 {
        return None;
    }
    let mut basis = [0u32; 10];
    for (b, slot) in basis.iter_mut().enumerate() {
        *slot = 1u32 << b;
    }
    // Walk from the last word (n - 1) down to word 2, advancing basis one step per position.
    for i in (2..n).rev() {
        for d in 1..1024u16 {
            let mut syn = 0u32;
            for (b, &bv) in basis.iter().enumerate() {
                if (d >> b) & 1 == 1 {
                    syn ^= bv;
                }
            }
            if syn == res {
                trial[i] = idx[i] ^ d;
                if valid_indices(&trial) {
                    return Some(i + 1);
                }
                trial[i] = idx[i];
            }
        }
        for slot in &mut basis {
            *slot = polymod_step(*slot, 0);
        }
    }
    None
}

// ------------------------------------------------------------------ share

/// Optional output label: `share I/N:` or `share gG I/N:`.
fn valid_share_label(tag: &str) -> bool {
    fn digits(s: &str) -> bool {
        !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
    }
    fn member(s: &str) -> bool {
        s.split_once('/')
            .is_some_and(|(a, b)| digits(a) && digits(b))
    }
    let mut parts = tag.split_whitespace();
    match (parts.next(), parts.next(), parts.next()) {
        (Some(m), None, None) => member(m),
        (Some(g), Some(m), None) => g.strip_prefix('g').is_some_and(digits) && member(m),
        _ => false,
    }
}

/// One decoded share. `gt`, `g` and `t` are actual counts (not -1).
pub struct Share {
    pub id: u16,
    pub ext: bool,
    pub e: u8,
    pub group: u8,
    pub gt: u8,
    pub g: u8,
    pub member: u8,
    pub t: u8,
    value: Zeroizing<Vec<u8>>,
}

impl Share {
    /// Parse a mnemonic (an optional `share I/N: ` label from `--split`
    /// output is stripped). Words are separated by whitespace and matched
    /// case-insensitively, exactly or by their unique 4-letter prefix.
    pub fn parse(mnemonic: &str) -> Res<Share> {
        let mnemonic = match mnemonic.trim_start().strip_prefix("share ") {
            Some(rest) => match rest.split_once(':') {
                Some((tag, tail)) if valid_share_label(tag) => tail,
                _ => mnemonic,
            },
            None => mnemonic,
        };
        let list = words();
        let count = mnemonic.split_whitespace().count();
        let mut idx: Zeroizing<Vec<u16>> = Zeroizing::new(Vec::with_capacity(count));
        for (n, w) in mnemonic.split_whitespace().enumerate() {
            let lw = Zeroizing::new(w.to_ascii_lowercase());
            // 4-letter prefixes are unique, so 4+ letters match at most one word
            let hit = list.binary_search(&lw.as_str()).ok().or_else(|| {
                (lw.len() >= 4)
                    .then(|| list.iter().position(|x| x.starts_with(lw.as_str())))
                    .flatten()
            });
            match hit {
                Some(i) => idx.push(i as u16),
                None => return Err(format!("word {} is not in the SLIP-39 wordlist", n + 1)),
            }
        }
        if idx.len() < MIN_WORDS {
            return Err(format!(
                "{} words: a share has at least {MIN_WORDS}",
                idx.len()
            ));
        }
        let ext = (idx[1] >> 4) & 1 == 1; // id(15) ext(1) e(4): bit 15 of the first 20
        if !checksum_ok(ext, &idx) {
            return Err(match locate_single_error(&idx) {
                Some(pos) => format!("checksum mismatch (word {pos} looks mistyped)"),
                None => "checksum mismatch: a mistyped or swapped word".into(),
            });
        }
        let id = ((u32::from(idx[0]) << 5) | (u32::from(idx[1]) >> 5)) as u16;
        let e = (idx[1] & 0xf) as u8;
        let m = (u32::from(idx[2]) << 10) | u32::from(idx[3]); // 20 bits
        let nib = |k: u32| ((m >> (16 - 4 * k)) & 0xf) as u8;
        let (group, gt, g, member, t) = (nib(0), nib(1) + 1, nib(2) + 1, nib(3), nib(4) + 1);
        // value words -> bits, minus the left padding
        let vwords = &idx[META_WORDS..idx.len() - CHECKSUM_WORDS];
        let bits = vwords.len() * RADIX_BITS;
        let pad = bits % 16;
        if pad > 8 {
            return Err("invalid share length".into());
        }
        let mut acc: u32 = 0;
        let mut nacc = 0usize;
        let mut value = Zeroizing::new(Vec::with_capacity(bits / 8));
        let mut skipped = 0usize;
        for &w in vwords {
            for b in (0..RADIX_BITS).rev() {
                let bit = (u32::from(w) >> b) & 1;
                if skipped < pad {
                    if bit != 0 {
                        return Err("invalid padding".into());
                    }
                    skipped += 1;
                    continue;
                }
                acc = (acc << 1) | bit;
                nacc += 1;
                if nacc == 8 {
                    value.push(acc as u8);
                    acc = 0;
                    nacc = 0;
                }
            }
        }
        if value.len() < 16 || !value.len().is_multiple_of(2) {
            return Err("invalid master secret length".into());
        }
        if gt > g {
            return Err("group threshold exceeds the group count".into());
        }
        Ok(Share {
            id,
            ext,
            e,
            group,
            gt,
            g,
            member,
            t,
            value,
        })
    }

    /// Encode as a mnemonic (words separated by single spaces).
    pub fn mnemonic(&self) -> Zeroizing<String> {
        let bits = self.value.len() * 8;
        let nwords = bits.div_ceil(RADIX_BITS);
        let total_words = META_WORDS + nwords + CHECKSUM_WORDS;
        let mut idx: Zeroizing<Vec<u16>> = Zeroizing::new(Vec::with_capacity(total_words));
        let head = (u32::from(self.id) << 5) | (u32::from(self.ext) << 4) | u32::from(self.e);
        idx.push((head >> 10) as u16);
        idx.push((head & 1023) as u16);
        let m = (u32::from(self.group) << 16)
            | (u32::from(self.gt - 1) << 12)
            | (u32::from(self.g - 1) << 8)
            | (u32::from(self.member) << 4)
            | u32::from(self.t - 1);
        idx.push((m >> 10) as u16);
        idx.push((m & 1023) as u16);
        let pad = nwords * RADIX_BITS - bits;
        let mut acc: u32 = 0;
        let mut nacc = pad; // leading zero bits
        for &byte in self.value.iter() {
            for b in (0..8).rev() {
                acc = (acc << 1) | ((u32::from(byte) >> b) & 1);
                nacc += 1;
                if nacc == RADIX_BITS {
                    idx.push(acc as u16);
                    acc = 0;
                    nacc = 0;
                }
            }
        }
        debug_assert_eq!(nacc, 0);
        let ck = create_checksum(self.ext, &idx);
        idx.extend_from_slice(&ck);
        assert_eq!(idx.capacity(), total_words);
        let list = words();
        let cap: usize = idx
            .iter()
            .map(|&w| list[usize::from(w)].len())
            .sum::<usize>()
            + idx.len()
            - 1;
        let mut out = Zeroizing::new(String::with_capacity(cap));
        for (i, &w) in idx.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(list[usize::from(w)]);
        }
        assert_eq!(out.capacity(), cap);
        out
    }

    fn set_key(&self) -> (u16, bool, u8, u8, u8, usize) {
        (self.id, self.ext, self.e, self.gt, self.g, self.value.len())
    }
}

/// Words that start every share of one set (id + iteration exponent).
pub const SET_PREFIX_WORDS: usize = ID_EXP_WORDS;

// -------------------------------------------------------------- generate

/// A single-group `t`-of-`n` set for `master`, empty SLIP-39
/// passphrase, extendable flag clear: older SLIP-39 tools (before the
/// 2024 extendable update) reject flagged shares. The standalone CLI
/// exposes the flag explicitly for interoperability.
pub fn generate(t: u8, n: u8, master: &[u8]) -> Res<Vec<Zeroizing<String>>> {
    generate_groups(1, &[(t, n)], master, b"", false, ITERATION_EXP)
}

/// A general SLIP-39 set: `gt` of `groups.len()` groups, each with its
/// own member threshold/count. The passphrase is exact bytes (the CLI
/// applies SLIP-39's NFKD normalization); `ext` and `e` are encoded.
pub fn generate_groups(
    gt: u8,
    groups: &[(u8, u8)],
    master: &[u8],
    passphrase: &[u8],
    ext: bool,
    e: u8,
) -> Res<Vec<Zeroizing<String>>> {
    crate::scrubbed(|| {
        let g = u8::try_from(groups.len()).map_err(|_| "at most 16 groups".to_owned())?;
        if g == 0 || g > 16 || !(1..=g).contains(&gt) {
            return Err(format!(
                "need 1 <= group threshold <= group count <= 16, got {gt}/{g}"
            ));
        }
        if e > 15 {
            return Err(format!("iteration exponent must be 0..=15, got {e}"));
        }
        for &(t, n) in groups {
            if t == 0 || t > n || n > 16 {
                return Err(format!(
                    "need 1 <= member threshold <= member count <= 16, got {t}/{n}"
                ));
            }
        }
        if g == 1 && groups[0].0 == 1 && groups[0].1 > 1 {
            return Err("a single-group 1-of-N split just copies the secret: use 1/1, or a threshold of 2 or more".into());
        }
        if master.len() < 16 || master.len() > 128 || !master.len().is_multiple_of(2) {
            return Err("master secret must be an even length between 16 and 128 bytes".into());
        }
        let mut rng = crate::csprng().map_err(|e| e.to_string())?;
        let id = (rng.next_u32() & 0x7fff) as u16;
        let ems = feistel(master, passphrase, e, id, ext, false);
        let group_values = split_secret(gt, g, &ems)?;
        let mut out = Vec::new();
        for (i, (group_value, &(t, n))) in group_values.iter().zip(groups).enumerate() {
            for (j, value) in split_secret(t, n, group_value)?.into_iter().enumerate() {
                out.push(
                    Share {
                        id,
                        ext,
                        e,
                        group: i as u8,
                        gt,
                        g,
                        member: j as u8,
                        t,
                        value,
                    }
                    .mnemonic(),
                );
            }
        }
        Ok(out)
    })
}

/// A fresh random master secret, split `t`-of-`n`: returns the
/// lowercase-hex master secret and the share mnemonics.
pub fn new_split(t: u8, n: u8) -> Res<(Zeroizing<String>, Vec<Zeroizing<String>>)> {
    new_split_with_passphrase(t, n, b"")
}

/// [`new_split`] with a SLIP-39 passphrase (exact bytes; the CLI
/// applies NFKD normalization).
pub fn new_split_with_passphrase(
    t: u8,
    n: u8,
    passphrase: &[u8],
) -> Res<(Zeroizing<String>, Vec<Zeroizing<String>>)> {
    crate::scrubbed(|| {
        let mut ms = Zeroizing::new([0u8; SECRET_LEN]);
        crate::csprng()
            .map_err(|e| e.to_string())?
            .fill_bytes(&mut ms[..]);
        let shares = generate_groups(1, &[(t, n)], &ms[..], passphrase, false, ITERATION_EXP)?;
        Ok((passphrase_from_master(&ms[..]), shares))
    })
}

/// Lowercase-hex encoding of a master secret.
pub fn passphrase_from_master(ms: &[u8]) -> Zeroizing<String> {
    let mut s = Zeroizing::new(String::with_capacity(ms.len() * 2));
    for b in ms {
        s.push(char::from(b"0123456789abcdef"[usize::from(b >> 4)]));
        s.push(char::from(b"0123456789abcdef"[usize::from(b & 15)]));
    }
    s
}

// --------------------------------------------------------------- combine

/// Gathers shares one by one (prompting) and tells when a complete set
/// is in. Inconsistent shares are rejected on `add`, leaving the
/// collector unchanged, so a prompt can simply ask again.
#[derive(Default)]
pub struct Collector {
    shares: Vec<Share>,
}

pub enum Progress {
    /// More shares needed; human-readable status.
    Need(String),
    Complete,
}

impl Collector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, s: Share) -> Res<Progress> {
        if let Some(f) = self.shares.first() {
            if s.set_key() != f.set_key() {
                return Err(if s.id != f.id || s.ext != f.ext || s.e != f.e {
                    "this share belongs to a different set (its first two words differ)".into()
                } else {
                    "this share doesn't match the others (group settings or length)".into()
                });
            }
        }
        if self
            .shares
            .iter()
            .any(|x| x.group == s.group && x.member == s.member)
        {
            return Err("this share was already entered".into());
        }
        if self.shares.iter().any(|x| x.group == s.group && x.t != s.t) {
            return Err("this share's member threshold differs from its group's".into());
        }
        // a group that is already complete needs nothing more
        if self.group_count(s.group) >= usize::from(s.t) {
            return Err("this share's group is already complete".into());
        }
        self.shares.push(s);
        Ok(self.progress())
    }

    fn group_count(&self, g: u8) -> usize {
        self.shares.iter().filter(|x| x.group == g).count()
    }

    fn complete_groups(&self) -> Vec<u8> {
        let mut gs: Vec<u8> = Vec::new();
        for s in &self.shares {
            if !gs.contains(&s.group) && self.group_count(s.group) >= usize::from(s.t) {
                gs.push(s.group);
            }
        }
        gs
    }

    pub fn progress(&self) -> Progress {
        let Some(f) = self.shares.first() else {
            return Progress::Need("no share yet".into());
        };
        let done = self.complete_groups().len();
        if done >= usize::from(f.gt) {
            return Progress::Complete;
        }
        if f.g == 1 {
            return Progress::Need(format!("{} of {} shares", self.shares.len(), f.t));
        }
        let mut parts = Vec::new();
        let mut seen: Vec<u8> = Vec::new();
        for s in &self.shares {
            if !seen.contains(&s.group) {
                seen.push(s.group);
                parts.push(format!(
                    "group {}: {} of {}",
                    s.group + 1,
                    self.group_count(s.group),
                    s.t
                ));
            }
        }
        Progress::Need(format!(
            "{} of {} groups complete ({})",
            done,
            f.gt,
            parts.join(", ")
        ))
    }

    /// Recover the master secret (empty SLIP-39 passphrase unless given).
    pub fn finish(&self, passphrase: &[u8]) -> Res<Zeroizing<Vec<u8>>> {
        crate::scrubbed(|| {
            let f = self.shares.first().ok_or("no shares")?;
            let groups = self.complete_groups();
            if groups.len() < usize::from(f.gt) {
                return Err(match self.progress() {
                    Progress::Need(m) => format!("not enough shares: {m}"),
                    Progress::Complete => unreachable!(),
                });
            }
            let mut gvals: Vec<(u8, Zeroizing<Vec<u8>>)> = Vec::new();
            for &g in groups.iter().take(usize::from(f.gt)) {
                let members: Vec<&Share> = self.shares.iter().filter(|s| s.group == g).collect();
                let t = members[0].t;
                let pts: Vec<(u8, &[u8])> = members
                    .iter()
                    .take(usize::from(t))
                    .map(|s| (s.member, &s.value[..]))
                    .collect();
                gvals.push((g, recover_secret(t, &pts)?));
            }
            let pts: Vec<(u8, &[u8])> = gvals.iter().map(|(g, v)| (*g, &v[..])).collect();
            let ems = recover_secret(f.gt, &pts)?;
            Ok(feistel(&ems, passphrase, f.e, f.id, f.ext, true))
        })
    }
}

/// Strict batch combine, as the spec's "Combining the shares": exactly
/// GT groups, each with exactly its member threshold.
pub fn combine(mnemonics: &[&str], passphrase: &[u8]) -> Res<Zeroizing<Vec<u8>>> {
    let shares = mnemonics
        .iter()
        .map(|m| Share::parse(m))
        .collect::<Res<Vec<_>>>()?;
    let f = shares.first().ok_or("no shares")?;
    if shares.iter().any(|s| s.set_key() != f.set_key()) {
        return Err("shares from different sets".into());
    }
    let mut groups: Vec<u8> = shares.iter().map(|s| s.group).collect();
    groups.sort_unstable();
    groups.dedup();
    if groups.len() != usize::from(f.gt) {
        return Err(format!("{} groups given, {} needed", groups.len(), f.gt));
    }
    for &g in &groups {
        let m: Vec<&Share> = shares.iter().filter(|s| s.group == g).collect();
        if m.iter().any(|s| s.t != m[0].t) {
            return Err("mismatching member thresholds".into());
        }
        if m.len() != usize::from(m[0].t) {
            return Err(format!(
                "group {}: {} shares given, {} needed",
                g + 1,
                m.len(),
                m[0].t
            ));
        }
    }
    let mut c = Collector::new();
    for s in shares {
        c.add(s)?;
    }
    c.finish(passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gf_inverse() {
        for a in 1..=255u8 {
            assert_eq!(gmul(a, ginv(a)), 1);
        }
    }

    #[test]
    fn wordlist_shape() {
        let w = words();
        assert_eq!(w.len(), 1024);
        assert!(w.windows(2).all(|p| p[0] < p[1]), "sorted (binary search)");
    }

    #[test]
    fn dice_derivation_and_thresholds() {
        assert_eq!(min_dice_rolls(16), 50);
        assert_eq!(min_dice_rolls(24), 75);
        assert_eq!(min_dice_rolls(32), 100);
        assert_eq!(min_dice_rolls(48), 150);
        assert_eq!(min_dice_rolls(64), 200);

        let s32 = secret_from_dice(&"12345 ".repeat(20), 32).unwrap();
        let s32_compact = secret_from_dice(&"12345".repeat(20), 32).unwrap();
        assert_eq!(&s32[..], &s32_compact[..]);
        assert_eq!(
            s32.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "009d141cae4adfbe0a00397e1db74bb24b8977ace220caf703a455cf96212c92"
        );
        // Prefix property of SHA-512[..len] for identical roll sequence (>= 200 rolls):
        let rolls200 = "6".repeat(200);
        let d16 = secret_from_dice(&rolls200, 16).unwrap();
        let d32 = secret_from_dice(&rolls200, 32).unwrap();
        let d64 = secret_from_dice(&rolls200, 64).unwrap();
        assert_eq!(&d16[..], &d64[..16]);
        assert_eq!(&d32[..], &d64[..32]);

        assert!(secret_from_dice(&"1".repeat(99), 32).is_err());
        assert!(secret_from_dice(&"1".repeat(100), 32).is_ok());
        assert!(secret_from_dice(&"1".repeat(49), 16).is_err());
        assert!(secret_from_dice(&"1".repeat(50), 16).is_ok());
        assert!(secret_from_dice(&format!("{}7", "1".repeat(100)), 32).is_err());
        assert!(secret_from_dice(&"1".repeat(250), 66).is_err());
        assert!(secret_from_dice(&"1".repeat(100), 31).is_err());
    }
}
