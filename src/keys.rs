//! Typed key values accepted by the standalone sidecars, including values
//! emitted by env-file key/value exports, e.g.
//! `totp+noexport:sha1:6:30:JBSWY3DPEHPK3PXP`.
//!
//! Grammar:
//!
//! ```text
//! totp[+noexport]:ALG:DIGITS:PERIOD:SECRET   ALG sha1|sha256|sha512, DIGITS 6..8,
//!                                            PERIOD 1..3600, SECRET base32 10..64 B
//! hmac[+noexport]:ALG:KEY                    ALG sha256|sha512, KEY base64url 16..128 B
//! ed25519[+noexport]:SEED                    SEED base64url, exactly 32 B
//! blake2b[+noexport]:KEY                     KEY base64url 16..64 B (keyed
//!                                            BLAKE2b-512; derivation only)
//! poly[+noexport]:BIRTHDAY:FEATURES:SECRET   BIRTHDAY 0..1023,
//!                                            FEATURES 0..7 (or 16..23 encrypted),
//!                                            SECRET base64url, canonical 19 B
//! ```
//!
//! Encodings are canonical: base32 uppercase and base64url, both
//! without padding, unused trailing bits zero. Errors never contain
//! the value or any part of it.

use zeroize::Zeroizing;

/// The `+noexport` flag as written after the type name.
pub const NOEXPORT: &str = "+noexport";

/// Key type (the part before the first `:` or `+`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Totp,
    Hmac,
    Ed25519,
    Blake2b,
    Poly,
}

impl Kind {
    pub const ALL: [Kind; 5] = [
        Kind::Totp,
        Kind::Hmac,
        Kind::Ed25519,
        Kind::Blake2b,
        Kind::Poly,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Totp => "totp",
            Kind::Hmac => "hmac",
            Kind::Ed25519 => "ed25519",
            Kind::Blake2b => "blake2b",
            Kind::Poly => "poly",
        }
    }

    fn from_name(s: &[u8]) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.name().as_bytes() == s)
    }
}

/// Hash algorithm of a TOTP or HMAC key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alg {
    Sha1,
    Sha256,
    Sha512,
}

impl Alg {
    /// Output length in bytes.
    pub fn hmac_len(self) -> usize {
        match self {
            Alg::Sha1 => 20,
            Alg::Sha256 => 32,
            Alg::Sha512 => 64,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Alg::Sha1 => "sha1",
            Alg::Sha256 => "sha256",
            Alg::Sha512 => "sha512",
        }
    }

    fn from_name(s: &[u8]) -> Option<Alg> {
        [Alg::Sha1, Alg::Sha256, Alg::Sha512]
            .into_iter()
            .find(|a| a.name().as_bytes() == s)
    }
}

/// Size limits (bytes after decoding).
pub const TOTP_SECRET_MIN: usize = 10;
pub const TOTP_SECRET_MAX: usize = 64;
pub const HMAC_KEY_MIN: usize = 16;
pub const HMAC_KEY_MAX: usize = 128;
pub const ED25519_SEED_LEN: usize = 32;
/// Keyed BLAKE2b (RFC 7693) takes keys up to 64 bytes.
pub const BLAKE2B_KEY_MIN: usize = 16;
pub const BLAKE2B_KEY_MAX: usize = 64;
pub const TOTP_DIGITS: std::ops::RangeInclusive<u8> = 6..=8;
pub const TOTP_PERIOD: std::ops::RangeInclusive<u32> = 1..=3600;

/// The key material and its parameters (all secret buffers live on the
/// heap, so moving `Key` or `Typed` across stack frames copies pointers
/// only, never key bytes).
pub enum Key {
    Totp {
        alg: Alg,
        digits: u8,
        period: u32,
        secret: Zeroizing<Vec<u8>>,
    },
    Hmac {
        alg: Alg,
        key: Zeroizing<Vec<u8>>,
    },
    Ed25519 {
        seed: Box<Zeroizing<[u8; ED25519_SEED_LEN]>>,
    },
    /// Keyed BLAKE2b-512 derivation key.
    Blake2b {
        key: Zeroizing<Vec<u8>>,
    },
    /// Canonical 150-bit Polyseed payload plus its stable metadata. Encrypted
    /// records (`features` in `16..=23`) are accepted for preservation/re-encoding
    /// and SLIP-39 splitting, not key derivation.
    Poly(crate::polyseed::Polyseed),
}

/// Never shows key material.
impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Key::{:?}(…)", self.kind())
    }
}

/// The 4-hex-digit check value: first 2 bytes of SHA-256 of `bytes`,
/// to compare with a paper copy. The full digest is secret-equivalent
/// (for an HMAC key > 64 bytes it is the HMAC key) and is wiped;
/// `scrubbed` wipes dead stack frames.
pub fn check_bytes(bytes: &[u8]) -> String {
    use sha2::Digest;
    crate::scrubbed(|| {
        let mut d = Zeroizing::new([0u8; 32]);
        let mut h = sha2::Sha256::new();
        h.update(bytes);
        h.finalize_into((&mut d[..]).try_into().expect("32 bytes"));
        format!("{:02x}{:02x}", d[0], d[1])
    })
}

/// SLIP-39 checks identify the recoverable key payload. Typed `poly` input
/// arrives here as `polyseed_store`, as does explicitly supplied storage;
/// fully validated unencrypted storage therefore uses its 19-byte secret,
/// matching `polyseed encode`/`decode`. All other input uses the exact
/// recovered bytes.
pub fn slip39_check_bytes(bytes: &[u8]) -> String {
    check_bytes(crate::polyseed::Polyseed::storage_secret(bytes).unwrap_or(bytes))
}

impl Key {
    pub fn kind(&self) -> Kind {
        match self {
            Key::Totp { .. } => Kind::Totp,
            Key::Hmac { .. } => Kind::Hmac,
            Key::Ed25519 { .. } => Kind::Ed25519,
            Key::Blake2b { .. } => Kind::Blake2b,
            Key::Poly(_) => Kind::Poly,
        }
    }

    /// The check value: the first 4 hex digits of SHA-256 of the key
    /// bytes as stored (ed25519: the 32-byte seed), to compare with a
    /// paper copy. `None` for totp (issued by the service; no paper copy)
    /// and for passphrase-encrypted `Poly` records (the seed check covers
    /// the unencrypted secret only).
    pub fn check(&self) -> Option<String> {
        let bytes: &[u8] = match self {
            Key::Totp { .. } => return None,
            Key::Poly(p) if p.is_encrypted() => return None,
            Key::Hmac { key, .. } | Key::Blake2b { key } => key,
            Key::Ed25519 { seed } => &seed[..],
            Key::Poly(p) => p.secret(),
        };
        Some(check_bytes(bytes))
    }
}

/// A parsed typed value.
pub struct Typed {
    pub noexport: bool,
    pub key: Key,
}

/// Why a value is not a valid typed value. The message never contains
/// any part of the value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ParseError(pub String);

fn err<T>(m: impl Into<String>) -> Result<T, ParseError> {
    Err(ParseError(m.into()))
}

/// The type named at the start of `value` (`totp`, `totp+noexport`,
/// …, followed by `:`), whether or not the rest parses. `None` for
/// anything else, e.g. a plain string.
pub fn kind_of(value: &[u8]) -> Option<Kind> {
    let colon = value.iter().position(|&b| b == b':')?;
    let head = &value[..colon];
    let name = head.strip_suffix(NOEXPORT.as_bytes()).unwrap_or(head);
    Kind::from_name(name)
}

/// True if `value` carries the `+noexport` flag: it starts with
/// `<known type>+noexport:`. Deliberately does not require the rest to
/// parse, so a damaged marked value is still recognized (fails closed).
pub fn marked(value: &[u8]) -> bool {
    Kind::ALL.iter().any(|k| {
        let p = k.name().len();
        value.len() > p + NOEXPORT.len()
            && value.starts_with(k.name().as_bytes())
            && value[p..].starts_with(NOEXPORT.as_bytes())
            && value[p + NOEXPORT.len()] == b':'
    })
}

/// Parse a typed value exactly.
pub fn parse(value: &[u8]) -> Result<Typed, ParseError> {
    let Some(kind) = kind_of(value) else {
        return err(
            "not a typed key value (expected totp:…, hmac:…, ed25519:…, blake2b:… or poly:…)",
        );
    };
    let colon = value
        .iter()
        .position(|&b| b == b':')
        .expect("kind_of found it");
    let noexport = value[..colon].ends_with(NOEXPORT.as_bytes());
    let fields: Vec<&[u8]> = value[colon + 1..].split(|&b| b == b':').collect();
    let key = match kind {
        Kind::Totp => {
            let [alg, digits, period, secret] = fields[..] else {
                return err("totp: expected totp:ALG:DIGITS:PERIOD:SECRET");
            };
            let alg = Alg::from_name(alg).ok_or_else(|| {
                ParseError("totp: algorithm must be sha1, sha256 or sha512".into())
            })?;
            let digits = match digits {
                [d] if (b'6'..=b'8').contains(d) => d - b'0',
                _ => return err("totp: digits must be 6, 7 or 8"),
            };
            let period = decimal(period)
                .filter(|p| TOTP_PERIOD.contains(p))
                .ok_or_else(|| {
                    ParseError("totp: period must be 1..3600 seconds (no leading zeros)".into())
                })?;
            let secret =
                base32_decode(secret).map_err(|e| ParseError(format!("totp: secret: {e}")))?;
            if !(TOTP_SECRET_MIN..=TOTP_SECRET_MAX).contains(&secret.len()) {
                return err(format!(
                    "totp: secret must be {TOTP_SECRET_MIN}..{TOTP_SECRET_MAX} bytes"
                ));
            }
            Key::Totp {
                alg,
                digits,
                period,
                secret,
            }
        }
        Kind::Hmac => {
            let [alg, key] = fields[..] else {
                return err("hmac: expected hmac:ALG:KEY");
            };
            let alg = match Alg::from_name(alg) {
                Some(a @ (Alg::Sha256 | Alg::Sha512)) => a,
                _ => return err("hmac: algorithm must be sha256 or sha512"),
            };
            let key = base64url_decode(key).map_err(|e| ParseError(format!("hmac: key: {e}")))?;
            if !(HMAC_KEY_MIN..=HMAC_KEY_MAX).contains(&key.len()) {
                return err(format!(
                    "hmac: key must be {HMAC_KEY_MIN}..{HMAC_KEY_MAX} bytes"
                ));
            }
            Key::Hmac { alg, key }
        }
        Kind::Ed25519 => {
            let [seed] = fields[..] else {
                return err("ed25519: expected ed25519:SEED");
            };
            let raw =
                base64url_decode(seed).map_err(|e| ParseError(format!("ed25519: seed: {e}")))?;
            if raw.len() != ED25519_SEED_LEN {
                return err(format!("ed25519: seed must be {ED25519_SEED_LEN} bytes"));
            }
            let mut s = Box::new(Zeroizing::new([0u8; ED25519_SEED_LEN]));
            s.copy_from_slice(&raw);
            Key::Ed25519 { seed: s }
        }
        Kind::Blake2b => {
            let [key] = fields[..] else {
                return err("blake2b: expected blake2b:KEY");
            };
            let key =
                base64url_decode(key).map_err(|e| ParseError(format!("blake2b: key: {e}")))?;
            if !(BLAKE2B_KEY_MIN..=BLAKE2B_KEY_MAX).contains(&key.len()) {
                return err(format!(
                    "blake2b: key must be {BLAKE2B_KEY_MIN}..{BLAKE2B_KEY_MAX} bytes"
                ));
            }
            Key::Blake2b { key }
        }
        Kind::Poly => {
            let [birthday, features, secret] = fields[..] else {
                return err("poly: expected poly:BIRTHDAY:FEATURES:SECRET");
            };
            let birthday = decimal(birthday).filter(|b| *b <= 1023).ok_or_else(|| {
                ParseError("poly: birthday must be 0..1023 (no leading zeros)".into())
            })?;
            let features = decimal(features)
                .filter(|f| *f <= 7 || (16..=23).contains(f))
                .ok_or_else(|| {
                    ParseError("poly: features must be 0..7 or 16..23 (no leading zeros)".into())
                })?;
            let secret =
                base64url_decode(secret).map_err(|e| ParseError(format!("poly: secret: {e}")))?;
            let p = if features <= 7 {
                crate::polyseed::Polyseed::new(&secret, birthday as u16, features as u8)
            } else {
                crate::polyseed::Polyseed::new_encrypted(&secret, birthday as u16, features as u8)
            }
            .map_err(ParseError)?;
            Key::Poly(p)
        }
    };
    Ok(Typed { noexport, key })
}

/// The canonical text form of `t` (buffer sized once, wiped on drop).
pub fn encode(t: &Typed) -> Zeroizing<Vec<u8>> {
    let flag = if t.noexport { NOEXPORT } else { "" };
    let mut out = Zeroizing::new(Vec::with_capacity(32 + 2 * HMAC_KEY_MAX));
    let mut push = |s: &[u8]| out.extend_from_slice(s);
    match &t.key {
        Key::Totp {
            alg,
            digits,
            period,
            secret,
        } => {
            push(format!("totp{flag}:{}:{digits}:{period}:", alg.name()).as_bytes());
            push(&base32_encode(secret));
        }
        Key::Hmac { alg, key } => {
            push(format!("hmac{flag}:{}:", alg.name()).as_bytes());
            push(&base64url_encode(key));
        }
        Key::Ed25519 { seed } => {
            push(format!("ed25519{flag}:").as_bytes());
            push(&base64url_encode(&seed[..]));
        }
        Key::Blake2b { key } => {
            push(format!("blake2b{flag}:").as_bytes());
            push(&base64url_encode(key));
        }
        Key::Poly(p) => {
            push(format!("poly{flag}:{}:{}:", p.birthday, p.features).as_bytes());
            push(&base64url_encode(p.secret()));
        }
    }
    out
}

/// Decode hex, standard base64 (with or without `=` padding), or
/// base64url (with or without `=` padding) into raw bytes.
pub fn import_bytes(input: &str) -> Result<Zeroizing<Vec<u8>>, ParseError> {
    let s = input.trim().as_bytes();
    if s.is_empty() {
        return err("empty");
    }
    if s.len().is_multiple_of(2) && s.iter().all(u8::is_ascii_hexdigit) {
        let mut out = Zeroizing::new(Vec::with_capacity(s.len() / 2));
        for c in s.chunks(2) {
            let hi = (c[0] as char).to_digit(16).expect("hex") as u8;
            let lo = (c[1] as char).to_digit(16).expect("hex") as u8;
            out.push(hi << 4 | lo);
        }
        return Ok(out);
    }
    let body = s
        .strip_suffix(b"==")
        .or_else(|| s.strip_suffix(b"="))
        .unwrap_or(s);
    let std = body.iter().any(|c| matches!(c, b'+' | b'/'));
    let url = body.iter().any(|c| matches!(c, b'-' | b'_'));
    if std && url {
        return err("neither hex nor base64 (mixed alphabets)");
    }
    let alpha = if std { B64 } else { B64URL };
    if body.len() != s.len() && !s.len().is_multiple_of(4) {
        return err("bad base64 padding");
    }
    unpack(
        body.iter()
            .map(|c| alpha.iter().position(|a| a == c).map(|p| p as u8)),
        6,
        body.len(),
    )
    .map_err(|_| ParseError("neither hex nor base64".into()))
}

/// If `input` (trimmed) is a typed key value (`totp:…`, `ed25519:…`,
/// `poly:…`, `+noexport` included), optionally preceded by an env-file
/// `[export ]NAME=` assignment, return `(kind, value_slice)`. Base64 `=`
/// padding is never mistaken for an assignment because the RHS must start
/// with a known `<kind>[+noexport]:` prefix.
pub fn strip_typed_env(input: &str) -> Option<(Kind, &str)> {
    let trimmed = input.trim();
    let rest = trimmed
        .strip_prefix("export ")
        .or_else(|| trimmed.strip_prefix("export\t"))
        .map(str::trim_start)
        .unwrap_or(trimmed);
    let val = match rest.split_once('=') {
        Some((lhs, rhs))
            if !lhs.is_empty()
                && !lhs.as_bytes()[0].is_ascii_digit()
                && lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                && kind_of(rhs.as_bytes()).is_some() =>
        {
            rhs
        }
        _ => trimmed,
    };
    kind_of(val.as_bytes()).map(|k| (k, val))
}

/// Extract raw secret bytes for `sidecar slip39 split`: accepts a typed
/// key (`ed25519:…`, `blake2b:…`, `hmac:…`, `totp:…`, `poly:…`; `+noexport`
/// included; `poly` is serialized in Polyseed's official 32-byte
/// `polyseed_store` format so birthday, features and checksum survive
/// SLIP-39 splitting), optionally preceded by `[export ]NAME=`, or bare
/// hex / base64 / base64url as in [`import_bytes`]. Errors never contain
/// the input.
pub fn secret_bytes(input: &str) -> Result<Zeroizing<Vec<u8>>, ParseError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return err("empty secret");
    }
    if let Some((_, val)) = strip_typed_env(trimmed) {
        let t = parse(val.as_bytes())?;
        return Ok(match t.key {
            Key::Totp { secret, .. } => secret,
            Key::Hmac { key, .. } | Key::Blake2b { key } => key,
            Key::Ed25519 { seed } => Zeroizing::new(seed[..].to_vec()),
            Key::Poly(p) => Zeroizing::new(p.to_storage()[..].to_vec()),
        });
    }
    import_bytes(trimmed)
}

/// Extract master seed bytes for SLIP-0021 derivation: accepts bare hex /
/// base64 / base64url as in [`import_bytes`], or a symmetric/seed typed key
/// (`blake2b:…`, `hmac:…`, `ed25519:…`, optionally preceded by `[export ]NAME=`).
/// `poly` and `totp` typed keys are refused as master seeds.
pub fn master_seed_bytes(input: &str) -> Result<Zeroizing<Vec<u8>>, ParseError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return err("empty master seed");
    }
    if let Some((kind, val)) = strip_typed_env(trimmed) {
        if matches!(kind, Kind::Poly | Kind::Totp) {
            return err(format!(
                "typed `{}` record is a leaf secret, not a SLIP-0021 master seed",
                kind.name()
            ));
        }
        let t = parse(val.as_bytes())?;
        return Ok(match t.key {
            Key::Hmac { key, .. } | Key::Blake2b { key } => key,
            Key::Ed25519 { seed } => Zeroizing::new(seed[..].to_vec()),
            Key::Totp { .. } | Key::Poly(_) => unreachable!(),
        });
    }
    import_bytes(trimmed)
}

/// Canonical decimal without sign or leading zeros (`u32`).
pub fn decimal(s: &[u8]) -> Option<u32> {
    if s.is_empty()
        || s.len() > 9
        || (s[0] == b'0' && s.len() > 1)
        || !s.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    std::str::from_utf8(s).ok()?.parse().ok()
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Pack `bits`-wide symbols into bytes. Canonical: no leftover symbol
/// that carries a whole byte's worth of nothing, leftover bits zero.
fn unpack(
    sym: impl Iterator<Item = Option<u8>>,
    bits: u32,
    n: usize,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut out = Zeroizing::new(Vec::with_capacity(n * bits as usize / 8));
    let mut acc: u32 = 0;
    let mut have: u32 = 0;
    for s in sym {
        let v = s.ok_or("invalid character")?;
        acc = (acc << bits) | u32::from(v);
        have += bits;
        if have >= 8 {
            have -= 8;
            out.push((acc >> have) as u8);
            acc &= (1 << have) - 1;
        }
    }
    if have >= bits || acc != 0 {
        return Err("not canonical (bad length or trailing bits)");
    }
    Ok(out)
}

fn pack(data: &[u8], bits: u32, alphabet: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity((data.len() * 8).div_ceil(bits as usize)));
    let mut acc: u32 = 0;
    let mut have: u32 = 0;
    let mask = (1u32 << bits) - 1;
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        have += 8;
        while have >= bits {
            have -= bits;
            out.push(alphabet[((acc >> have) & mask) as usize]);
        }
        acc &= (1 << have) - 1;
    }
    if have > 0 {
        out.push(alphabet[((acc << (bits - have)) & mask) as usize]);
    }
    out
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// RFC 4648 §4 base64 with padding (public data: keys, signatures).
pub fn base64_encode(data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut out = pack(data, 6, B64);
    while !out.len().is_multiple_of(4) {
        out.push(b'=');
    }
    out
}

/// RFC 4648 §6 base32, uppercase, no padding.
pub fn base32_encode(data: &[u8]) -> Zeroizing<Vec<u8>> {
    pack(data, 5, B32)
}

/// Canonical base32 (uppercase, no padding, zero trailing bits).
pub fn base32_decode(s: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if s.is_empty() {
        return Err("empty");
    }
    unpack(
        s.iter()
            .map(|c| B32.iter().position(|a| a == c).map(|p| p as u8)),
        5,
        s.len(),
    )
}

/// RFC 4648 §5 base64url, no padding.
pub fn base64url_encode(data: &[u8]) -> Zeroizing<Vec<u8>> {
    pack(data, 6, B64URL)
}

/// Canonical base64url (no padding, zero trailing bits).
pub fn base64url_decode(s: &[u8]) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if s.is_empty() {
        return Err("empty");
    }
    unpack(
        s.iter()
            .map(|c| B64URL.iter().position(|a| a == c).map(|p| p as u8)),
        6,
        s.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";

    #[test]
    fn base32_rfc4648_vectors() {
        for (raw, enc) in [
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(&base32_encode(raw.as_bytes())[..], enc.as_bytes());
            assert_eq!(&base32_decode(enc.as_bytes()).unwrap()[..], raw.as_bytes());
        }
        assert!(base32_decode(b"MZ").is_err());
        assert!(base32_decode(b"M").is_err());
        assert!(base32_decode(b"MZXW6===").is_err());
        assert!(base32_decode(b"mzxw6").is_err());
    }

    #[test]
    fn base64url_vectors() {
        for (raw, enc) in [
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("\u{fb}\u{ff}", "w7vDvw"),
        ] {
            assert_eq!(&base64url_encode(raw.as_bytes())[..], enc.as_bytes());
            assert_eq!(
                &base64url_decode(enc.as_bytes()).unwrap()[..],
                raw.as_bytes()
            );
        }
        assert_eq!(&base64url_encode(&[0xfb, 0xff])[..], b"-_8");
        assert!(base64url_decode(b"Zh").is_err());
        assert!(base64url_decode(b"Z").is_err());
        assert!(base64url_decode(b"Zg==").is_err());
        assert!(base64url_decode(b"+/8").is_err());
    }

    #[test]
    fn slip39_check_uses_only_validated_polyseed_payload() {
        let secret = [2u8; 19];
        let p = crate::polyseed::Polyseed::new(&secret, 213, 5).unwrap();
        let storage = p.to_storage();
        assert_eq!(slip39_check_bytes(&storage[..]), check_bytes(&secret));

        let mut malformed = storage.to_vec();
        malformed[30] ^= 1;
        assert_eq!(slip39_check_bytes(&malformed), check_bytes(&malformed));
        let mut header_only = [0u8; 32];
        header_only[..8].copy_from_slice(b"POLYSEED");
        assert_eq!(slip39_check_bytes(&header_only), check_bytes(&header_only));

        // Encrypted polyseed_store (features = 21) hashes the full 32-byte SLIP-39 payload,
        // never surfacing a ciphertext-level 19-byte Polyseed check:
        let enc = crate::polyseed::Polyseed::new_encrypted(&secret, 213, 21).unwrap();
        let enc_storage = enc.to_storage();
        assert_eq!(
            slip39_check_bytes(&enc_storage[..]),
            check_bytes(&enc_storage[..])
        );
        assert_ne!(slip39_check_bytes(&enc_storage[..]), check_bytes(&secret));
        assert_eq!(Key::Poly(enc).check(), None);
    }

    #[test]
    fn typed_values_roundtrip() {
        let poly = format!(
            "poly:213:5:{}",
            std::str::from_utf8(&base64url_encode(&[2u8; 19])).unwrap()
        );
        let encrypted_poly = format!(
            "poly:213:21:{}",
            std::str::from_utf8(&base64url_encode(&[2u8; 19])).unwrap()
        );
        for v in [
            "totp:sha1:6:30:GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            "totp+noexport:sha512:8:3600:JBSWY3DPEHPK3PXP",
            "hmac:sha256:3q2-7wABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhs",
            "hmac+noexport:sha512:AAAAAAAAAAAAAAAAAAAAAA",
            &format!("ed25519:{SEED}"),
            &format!("ed25519+noexport:{SEED}"),
            "blake2b:AAAAAAAAAAAAAAAAAAAAAA",
            &poly,
            &encrypted_poly,
        ] {
            let t = parse(v.as_bytes()).unwrap_or_else(|e| panic!("{v}: {e}"));
            assert_eq!(&encode(&t)[..], v.as_bytes());
            assert_eq!(t.noexport, v.contains("+noexport"));
            assert_eq!(kind_of(v.as_bytes()), Some(t.key.kind()));
        }
    }

    #[test]
    fn import_bytes_accepts_hex_and_base64() {
        let raw = (0u8..32).collect::<Vec<_>>();
        let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let b64 = String::from_utf8(base64_encode(&raw).to_vec()).unwrap();
        let b64u = String::from_utf8(base64url_encode(&raw).to_vec()).unwrap();
        for s in [
            hex.clone(),
            hex.to_uppercase(),
            b64.clone(),
            b64.trim_end_matches('=').into(),
            b64u.clone(),
            format!("{b64u}="),
            format!(" {b64u}\n"),
        ] {
            assert_eq!(import_bytes(&s).unwrap().to_vec(), raw, "{s}");
        }
        assert!(import_bytes("ab+-").is_err());
        assert!(import_bytes("").is_err());
        assert!(import_bytes("Zh").is_err());
    }

    #[test]
    fn secret_bytes_accepts_typed_keys_env_lines_and_encodings() {
        let seed = base64url_decode(SEED.as_bytes()).unwrap();
        let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
        let b64 = String::from_utf8(base64_encode(&seed).to_vec()).unwrap();
        for inp in [
            format!("ed25519:{SEED}"),
            format!("ed25519+noexport:{SEED}"),
            format!("SIGNING=ed25519:{SEED}"),
            format!("  export SIGNING=ed25519+noexport:{SEED}  \n"),
            format!("hmac:sha256:{SEED}"),
            format!("blake2b:{SEED}"),
            hex,
            b64,
            SEED.to_owned(),
        ] {
            assert_eq!(&secret_bytes(&inp).unwrap()[..], &seed[..], "{inp}");
        }
        assert!(secret_bytes("").is_err());
        assert!(secret_bytes("SIGNING=ed25519:bad!!").is_err());
    }

    #[test]
    fn errors_never_contain_the_value() {
        let secret = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ";
        for v in [
            format!("totp:sha1:6:30:{secret}"),
            format!("hmac:sha256:{secret}"),
            format!("ed25519:{secret}"),
            format!("poly:213:0:{secret}"),
        ] {
            let e = parse(v.as_bytes()).err().expect("must fail").0;
            assert!(!e.contains("ZZZZ"), "{e}");
        }
        for v in [
            secret.to_owned(),
            format!("MASTER=blake2b:{secret}"),
            format!("LEAF=poly:213:0:{secret}"),
        ] {
            let e = master_seed_bytes(&v).expect_err("must fail").0;
            assert!(!e.contains("ZZZZ"), "{e}");
        }
    }
}
