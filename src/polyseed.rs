//! Polyseed mnemonic encoding (<https://github.com/tevador/polyseed>).
//!
//! `Polyseed` records store the canonical 150-bit secret and its metadata
//! (`from_bare` canonicalizes bare 19-byte entropy); `keygen`,
//! `keygen_scalar`, `monero_view_key` and `monero_address` implement
//! Polyseed's standard 32-byte PBKDF2-SHA256 seed derivation, Ed25519
//! spend-key reduction, Monero private view-key derivation, and offline
//! Monero mainnet address derivation.

use curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;
use curve25519_dalek::scalar::Scalar;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

pub const SECRET_LEN: usize = 19;
pub const STORAGE_LEN: usize = 32;
pub const NUM_WORDS: usize = 16;
pub const MIN_DICE_ROLLS: usize = 60;
pub const ENCRYPTED: u8 = 0x10;
const RESERVED: u8 = 0x08;
const DATE_BITS: u32 = 10;
const EPOCH: u64 = 1_635_768_000;
const TIME_STEP: u64 = 2_629_746;
const KDF_ITERATIONS: u32 = 10_000;
const STORAGE_HEADER: &[u8; 8] = b"POLYSEED";
const STORAGE_EXTRA: u8 = 0xff;
const STORAGE_FOOTER: u16 = 0x7000;

type Res<T> = Result<T, String>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coin(pub u16);

impl Coin {
    pub const MONERO: Coin = Coin(0);

    pub fn parse(s: &str) -> Res<Coin> {
        let lower = s.to_ascii_lowercase();
        let coin = match lower.as_str() {
            "monero" | "xmr" => 0,
            "aeon" => 1,
            "wownero" => 2,
            "beldex" => 3,
            _ => {
                let n: u16 = lower
                    .parse()
                    .map_err(|_| format!("unknown Polyseed coin '{s}'"))?;
                if n > 2047 {
                    return Err("Polyseed coin must be 0..=2047".into());
                }
                n
            }
        };
        Ok(Coin(coin))
    }

    pub fn name(self) -> String {
        match self.0 {
            0 => "monero".into(),
            1 => "aeon".into(),
            2 => "wownero".into(),
            3 => "beldex".into(),
            n => n.to_string(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Language {
    pub name: &'static str,
    native: &'static str,
    codes: &'static [&'static str],
    words: &'static str,
    separator: &'static str,
    prefix: bool,
    accents: bool,
    compose: bool,
}

impl Language {
    pub const ENGLISH: Language = Language {
        name: "English",
        native: "English",
        codes: &["en"],
        words: include_str!("wordlist/polyseed/en.txt"),
        separator: " ",
        prefix: true,
        accents: false,
        compose: false,
    };
    pub const ALL: [Language; 10] = [
        Language::ENGLISH,
        Language {
            name: "Japanese",
            native: "日本語",
            codes: &["jp", "ja"],
            words: include_str!("wordlist/polyseed/jp.txt"),
            separator: "　",
            prefix: false,
            accents: false,
            compose: true,
        },
        Language {
            name: "Korean",
            native: "한국어",
            codes: &["ko"],
            words: include_str!("wordlist/polyseed/ko.txt"),
            separator: " ",
            prefix: false,
            accents: false,
            compose: true,
        },
        Language {
            name: "Spanish",
            native: "español",
            codes: &["es", "espanol"],
            words: include_str!("wordlist/polyseed/es.txt"),
            separator: " ",
            prefix: true,
            accents: true,
            compose: true,
        },
        Language {
            name: "French",
            native: "français",
            codes: &["fr", "francais"],
            words: include_str!("wordlist/polyseed/fr.txt"),
            separator: " ",
            prefix: true,
            accents: true,
            compose: true,
        },
        Language {
            name: "Italian",
            native: "italiano",
            codes: &["it"],
            words: include_str!("wordlist/polyseed/it.txt"),
            separator: " ",
            prefix: true,
            accents: false,
            compose: false,
        },
        Language {
            name: "Czech",
            native: "čeština",
            codes: &["cs", "cz", "cestina"],
            words: include_str!("wordlist/polyseed/cs.txt"),
            separator: " ",
            prefix: true,
            accents: false,
            compose: false,
        },
        Language {
            name: "Portuguese",
            native: "português",
            codes: &["pt", "portugues"],
            words: include_str!("wordlist/polyseed/pt.txt"),
            separator: " ",
            prefix: true,
            accents: false,
            compose: false,
        },
        Language {
            name: "Chinese (Simplified)",
            native: "中文(简体)",
            codes: &["zh_s", "zh-s", "zh_cn", "zh-cn", "zh_hans", "zh-hans"],
            words: include_str!("wordlist/polyseed/zh_s.txt"),
            separator: " ",
            prefix: false,
            accents: false,
            compose: false,
        },
        Language {
            name: "Chinese (Traditional)",
            native: "中文(繁體)",
            codes: &["zh_t", "zh-t", "zh_tw", "zh-tw", "zh_hant", "zh-hant"],
            words: include_str!("wordlist/polyseed/zh_t.txt"),
            separator: " ",
            prefix: false,
            accents: false,
            compose: false,
        },
    ];

    pub fn parse(s: &str) -> Res<Language> {
        let s = s.trim();
        if s.is_empty() {
            return Err("Polyseed language must not be empty".into());
        }
        let lower = s.to_lowercase();
        let norm_nfc = crate::nfc(&lower);
        Language::ALL
            .into_iter()
            .find(|l| {
                l.name.to_ascii_lowercase() == lower
                    || l.native.to_lowercase() == *norm_nfc
                    || l.codes.iter().any(|c| *c == lower)
            })
            .ok_or_else(|| format!("unknown Polyseed language '{s}'"))
    }

    fn words(self) -> &'static [&'static str] {
        use std::sync::OnceLock;
        static LISTS: [OnceLock<Vec<&'static str>>; 10] = [
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
        ];
        let i = Language::ALL
            .iter()
            .position(|l| l == &self)
            .expect("known language");
        LISTS[i].get_or_init(|| self.words.lines().collect())
    }

    fn find(self, word: &str) -> Option<usize> {
        let input = comparable(word, self.accents);
        let prefix = self.prefix && input.len() >= 4;
        self.words().iter().position(|candidate| {
            let mut cand = candidate.bytes().filter(|b| !self.accents || *b < 0x80);
            if prefix {
                input.iter().all(|&b| cand.next() == Some(b))
            } else {
                cand.eq(input.iter().copied())
            }
        })
    }
}

/// Reference matching ignores non-ASCII bytes for accented Latin lists.
/// Input is secret-equivalent, so its normalized copy is zeroized.
fn comparable(s: &str, accents: bool) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
    if accents {
        out.extend(s.bytes().filter(|b| *b < 0x80));
    } else {
        out.extend(s.bytes());
    }
    out
}

/// Maximum UTF-8 byte length of an NFKD-normalized Polyseed passphrase
/// (`POLYSEED_STR_SIZE - 1` in the C reference, which asserts `< 576`).
pub const MAX_PASSPHRASE_NFKD: usize = 575;

#[derive(Debug, thiserror::Error)]
pub enum PhraseError {
    #[error("Polyseed phrase has {0} words; expected 16")]
    WordCount(usize),
    #[error("Polyseed phrase has words from no supported language")]
    UnknownLanguage,
    #[error("Polyseed checksum mismatch (wrong coin or mistyped phrase)")]
    Checksum,
    #[error("Polyseed phrase matches multiple languages with different seeds; use --language")]
    MultipleLanguages,
    #[error("Polyseed phrase uses the reserved KDF feature")]
    UnsupportedFeature,
}

#[derive(Debug, thiserror::Error)]
pub enum UnencryptedPhraseError {
    #[error("Polyseed phrase is passphrase-protected; decrypt first with `sidecar polyseed decode --passphrase`")]
    Encrypted,
    #[error("{0}")]
    Invalid(String),
}

/// Parsed 16-word Polyseed phrase after language resolution, coin mask
/// removal, checksum verification, and reserved-bit validation — ready
/// for optional passphrase decryption (`finish`).
pub struct CheckedPhrase {
    secret: Box<Zeroizing<[u8; SECRET_LEN]>>,
    birthday: u16,
    features: u8,
    pub language: Language,
}

impl CheckedPhrase {
    pub fn is_encrypted(&self) -> bool {
        self.features & ENCRYPTED != 0
    }

    /// Preserve the checked phrase payload without decrypting it. Unlike
    /// `Polyseed::new`, this can return a record with `ENCRYPTED` set; callers
    /// must not derive keys/addresses or apply a second passphrase to it.
    pub fn finish_no_decrypt(self) -> (Polyseed, Language, bool) {
        let encrypted = self.is_encrypted();
        (
            Polyseed {
                secret: self.secret,
                birthday: self.birthday,
                features: self.features,
            },
            self.language,
            encrypted,
        )
    }

    pub fn finish(self, passphrase: Option<&[u8]>) -> Res<(Polyseed, Language, bool)> {
        crate::scrubbed(|| {
            let mut secret = self.secret;
            let mut features = self.features;
            let encrypted = features & ENCRYPTED != 0;
            match (encrypted, passphrase) {
                (true, None) => {
                    return Err("Polyseed phrase is passphrase-protected; use --passphrase".into())
                }
                (false, Some(_)) => {
                    return Err(
                        "Polyseed phrase is not passphrase-protected; omit --passphrase".into(),
                    )
                }
                (true, Some(p)) => crypt(&mut secret, &mut features, p),
                (false, None) => {}
            }
            Ok((
                Polyseed::new(&secret[..], self.birthday, features)?,
                self.language,
                encrypted,
            ))
        })
    }
}

pub struct Polyseed {
    secret: Box<Zeroizing<[u8; SECRET_LEN]>>,
    pub birthday: u16,
    pub features: u8,
}

impl Polyseed {
    fn new_record(secret: &[u8], birthday: u16, features: u8) -> Res<Polyseed> {
        if secret.len() != SECRET_LEN {
            return Err(format!("Polyseed secret must be {SECRET_LEN} bytes"));
        }
        if secret[18] & 0xc0 != 0 {
            return Err("Polyseed secret has nonzero excess bits (not canonical 150 bits)".into());
        }
        if birthday > 1023 {
            return Err("Polyseed birthday index must be 0..=1023".into());
        }
        let mut s = Box::new(Zeroizing::new([0u8; SECRET_LEN]));
        s.copy_from_slice(secret);
        Ok(Polyseed {
            secret: s,
            birthday,
            features,
        })
    }

    pub fn new(secret: &[u8], birthday: u16, features: u8) -> Res<Polyseed> {
        if features > 7 {
            return Err("Polyseed user features must be 0..=7".into());
        }
        Self::new_record(secret, birthday, features)
    }

    /// Construct an encrypted record (`features` in `16..=23`, i.e. `ENCRYPTED`
    /// set and `RESERVED` clear) for preservation/re-encoding, not key derivation.
    pub fn new_encrypted(secret: &[u8], birthday: u16, features: u8) -> Res<Polyseed> {
        if !(ENCRYPTED..ENCRYPTED + 8).contains(&features) {
            return Err("Polyseed encrypted features must be 16..=23".into());
        }
        Self::new_record(secret, birthday, features)
    }

    pub fn is_encrypted(&self) -> bool {
        self.features & ENCRYPTED != 0
    }

    /// Import bare 19-byte entropy, canonicalizing its two excess bits.
    /// Returns whether the input was transformed. Typed records and storage
    /// do not use this lenient path.
    pub fn from_bare(secret: &[u8], birthday: u16, features: u8) -> Res<(Polyseed, bool)> {
        if secret.len() != SECRET_LEN {
            return Err(format!("Polyseed secret must be {SECRET_LEN} bytes"));
        }
        let mut s = Box::new(Zeroizing::new([0u8; SECRET_LEN]));
        s.copy_from_slice(secret);
        let transformed = s[18] & 0xc0 != 0;
        s[18] &= 0x3f;
        Ok((Self::new(&s[..], birthday, features)?, transformed))
    }

    /// Hash at least 60 six-sided-dice rolls into a canonical 150-bit secret.
    /// ASCII whitespace is ignored; the exact preimage is
    /// `SHA-256("sidecar-polyseed-dice-v1\0" || canonical_roll_digits)`.
    /// The versioned binary domain tag separates this derivation from other uses.
    pub fn from_dice(input: &str, birthday: u16, features: u8) -> Res<Polyseed> {
        crate::scrubbed(|| {
            use sha2::Digest;
            let mut rolls = Zeroizing::new(Vec::with_capacity(input.len()));
            for c in input.bytes().filter(|c| !c.is_ascii_whitespace()) {
                if !(b'1'..=b'6').contains(&c) {
                    return Err("Polyseed dice: only digits 1 to 6 and whitespace".into());
                }
                rolls.push(c);
            }
            if rolls.len() < MIN_DICE_ROLLS {
                return Err(format!(
                    "Polyseed dice: {} rolls; at least {MIN_DICE_ROLLS}",
                    rolls.len()
                ));
            }
            let mut digest = Box::new(Zeroizing::new([0u8; 32]));
            let mut h = Sha256::new();
            h.update(b"sidecar-polyseed-dice-v1\0");
            h.update(&rolls[..]);
            h.finalize_into((&mut digest[..]).try_into().expect("32 bytes"));
            digest[18] &= 0x3f;
            Self::new(&digest[..SECRET_LEN], birthday, features)
        })
    }

    pub fn secret(&self) -> &[u8] {
        &self.secret[..]
    }

    pub fn birthday_time(&self) -> u64 {
        EPOCH + u64::from(self.birthday) * TIME_STEP
    }

    /// Decoded `(year, month, day, hour, minute)` UTC timestamp for this
    /// birthday index (`EPOCH + birthday * TIME_STEP`).
    pub fn birthday_utc(&self) -> (i32, u32, u32, u32, u32) {
        let t = self.birthday_time();
        let (y, m, d) = birthday_date(t);
        let rem = (t % 86_400) as u32;
        (y, m, d, rem / 3_600, (rem % 3_600) / 60)
    }

    /// Standard `polyseed_keygen` 32-byte wallet root seed for `coin`:
    /// `PBKDF2-HMAC-SHA256(secret || 0^13, "POLYSEED key\0\xff\xff\xff" || coin_le32 || birthday_le32 || features_le32 || 0^4, 10000, 32)`.
    pub fn keygen(&self, coin: Coin) -> Box<Zeroizing<[u8; 32]>> {
        assert!(
            !self.is_encrypted(),
            "Polyseed::keygen called on an encrypted record"
        );
        crate::scrubbed(|| {
            let mut pw = Zeroizing::new([0u8; 32]);
            pw[..SECRET_LEN].copy_from_slice(&self.secret[..]);
            let mut salt = [0u8; 32];
            salt[..12].copy_from_slice(b"POLYSEED key");
            salt[13..16].copy_from_slice(&[0xff, 0xff, 0xff]);
            salt[16..20].copy_from_slice(&u32::from(coin.0).to_le_bytes());
            salt[20..24].copy_from_slice(&u32::from(self.birthday).to_le_bytes());
            salt[24..28].copy_from_slice(&u32::from(self.features).to_le_bytes());
            let mut out = Box::new(Zeroizing::new([0u8; 32]));
            pbkdf2_into(&pw[..], &salt, &mut out);
            out
        })
    }

    /// Standard 32-byte `polyseed_keygen` output reduced modulo the Ed25519
    /// group order `l` (`sc_reduce32`, matching Feather / Cake / `monero-wallet-cli`
    /// private spend scalar).
    pub fn keygen_scalar(&self, coin: Coin) -> Box<Zeroizing<[u8; 32]>> {
        let raw = self.keygen(coin);
        crate::scrubbed(|| {
            let mut s = Scalar::from_bytes_mod_order_wide(&wide64(&raw));
            let mut out = Box::new(Zeroizing::new([0u8; 32]));
            **out = s.to_bytes();
            s.zeroize();
            out
        })
    }

    /// Monero private view key: `sc_reduce32(Keccak-256(private spend key))`.
    pub fn monero_view_key(&self) -> Box<Zeroizing<[u8; 32]>> {
        let seed = self.keygen(Coin::MONERO);
        crate::scrubbed(|| {
            let (mut spend, mut view) = monero_scalars_from_seed(&seed);
            spend.zeroize();
            let mut out = Box::new(Zeroizing::new([0u8; 32]));
            **out = view.to_bytes();
            view.zeroize();
            out
        })
    }

    /// Derive the Monero mainnet address (`(0, 0)` primary `4…` address, or
    /// `(major, minor)` `8…` subaddress) from `polyseed_keygen(Coin::MONERO)`.
    pub fn monero_address(&self, major: u32, minor: u32) -> String {
        let seed = self.keygen(Coin::MONERO);
        crate::scrubbed(|| monero_address_from_seed(&seed, major, minor))
    }

    pub fn encode(
        &self,
        coin: Coin,
        lang: Language,
        passphrase: Option<&[u8]>,
    ) -> Zeroizing<String> {
        assert!(
            !(self.is_encrypted() && passphrase.is_some()),
            "Polyseed::encode called with a passphrase on an already-encrypted record"
        );
        crate::scrubbed(|| {
            let mut secret = Zeroizing::new(**self.secret);
            let mut features = self.features;
            if let Some(p) = passphrase {
                crypt(&mut secret, &mut features, p);
            }
            let mut poly = data_to_poly(&secret, self.birthday, features);
            poly[0] = eval(&poly);
            poly[1] ^= coin.0;
            let words = lang.words();
            let cap = poly
                .iter()
                .map(|i| words[usize::from(*i)].len() + lang.separator.len())
                .sum();
            let mut out = Zeroizing::new(String::with_capacity(cap));
            for (n, i) in poly.iter().enumerate() {
                if n > 0 {
                    out.push_str(lang.separator);
                }
                out.push_str(words[usize::from(*i)]);
            }
            if lang.compose {
                crate::nfc(&out)
            } else {
                out
            }
        })
    }

    /// Official 32-byte platform-independent `polyseed_store` binary
    /// serialization (`"POLYSEED"` || `(features<<10|birthday)`_le16 ||
    /// `secret[0..19]` || `0xff` || `(0x7000|checksum)`_le16).
    /// Even-sized (32 bytes), self-contained, and checksummed for SLIP-39.
    pub fn to_storage(&self) -> Box<Zeroizing<[u8; STORAGE_LEN]>> {
        crate::scrubbed(|| {
            let poly = data_to_poly(&self.secret, self.birthday, self.features);
            let checksum = eval(&poly);
            let mut out = Box::new(Zeroizing::new([0u8; STORAGE_LEN]));
            out[..8].copy_from_slice(STORAGE_HEADER);
            let v1 = (u16::from(self.features) << DATE_BITS) | self.birthday;
            out[8..10].copy_from_slice(&v1.to_le_bytes());
            out[10..10 + SECRET_LEN].copy_from_slice(&self.secret[..]);
            out[29] = STORAGE_EXTRA;
            let v2 = STORAGE_FOOTER | checksum;
            out[30..32].copy_from_slice(&v2.to_le_bytes());
            out
        })
    }

    /// Validate the structural 32-byte `polyseed_store` layout (header,
    /// canonical secret bits, footer, and GF(2048) checksum), independently
    /// of feature flags (`ENCRYPTED` / `RESERVED`).
    fn validate_storage_structure(storage: &[u8]) -> Res<(&[u8; SECRET_LEN], u16, u8)> {
        if storage.len() != STORAGE_LEN {
            return Err(format!("Polyseed storage must be {STORAGE_LEN} bytes"));
        }
        crate::scrubbed(|| {
            if &storage[..8] != STORAGE_HEADER {
                return Err("invalid Polyseed 32-byte storage header".into());
            }
            let v1 = u16::from_le_bytes([storage[8], storage[9]]);
            let birthday = v1 & 0x03ff;
            let features_u16 = v1 >> DATE_BITS;
            if features_u16 > 0x1f {
                return Err("invalid Polyseed 32-byte storage format".into());
            }
            let features = features_u16 as u8;
            if storage[10 + SECRET_LEN - 1] & 0xc0 != 0 {
                return Err(
                    "Polyseed secret has nonzero excess bits (not canonical 150 bits)".into(),
                );
            }
            if storage[29] != STORAGE_EXTRA {
                return Err("invalid Polyseed 32-byte storage format".into());
            }
            let v2 = u16::from_le_bytes([storage[30], storage[31]]);
            let checksum = v2 & 0x07ff;
            if (v2 & !0x07ff) != STORAGE_FOOTER {
                return Err("invalid Polyseed 32-byte storage footer".into());
            }
            let secret: &[u8; SECRET_LEN] = storage[10..10 + SECRET_LEN]
                .try_into()
                .expect("checked length");
            let mut poly = data_to_poly(secret, birthday, features);
            poly[0] = checksum;
            if eval(&poly) != 0 {
                return Err("Polyseed 32-byte storage checksum mismatch".into());
            }
            Ok((secret, birthday, features))
        })
    }

    /// True if `storage` is a structurally valid 32-byte `polyseed_store`
    /// record (regardless of `ENCRYPTED` or `RESERVED` feature bits).
    pub fn is_valid_storage(storage: &[u8]) -> bool {
        Self::validate_storage_structure(storage).is_ok()
    }

    /// Validate a 32-byte `polyseed_load` binary blob (header, canonical secret
    /// bits, footer, GF(2048) checksum, and non-reserved feature flags),
    /// returning `(secret, birthday, features)`.
    fn validate_storage_any(storage: &[u8]) -> Res<(&[u8; SECRET_LEN], u16, u8)> {
        let (secret, birthday, features) = Self::validate_storage_structure(storage)?;
        if features & RESERVED != 0 {
            return Err("Polyseed storage uses the reserved KDF feature".into());
        }
        Ok((secret, birthday, features))
    }

    /// Load a 32-byte unencrypted or passphrase-encrypted `polyseed_load`
    /// binary blob, verifying header, canonical secret bits, footer, GF(2048)
    /// checksum, and non-reserved feature flags.
    pub fn from_storage_any(storage: &[u8]) -> Res<Polyseed> {
        let (secret, birthday, features) = Self::validate_storage_any(storage)?;
        crate::scrubbed(|| Self::new_record(secret, birthday, features))
    }

    /// Load a 32-byte unencrypted `polyseed_load` binary blob, verifying
    /// header, canonical secret bits, footer, GF(2048) checksum, and
    /// feature flags.
    pub fn from_storage(storage: &[u8]) -> Res<Polyseed> {
        let p = Self::from_storage_any(storage)?;
        if p.is_encrypted() {
            return Err("Polyseed 32-byte storage is passphrase-encrypted; decrypt first".into());
        }
        Ok(p)
    }

    /// Return the 19-byte secret only when `storage` is a completely valid
    /// unencrypted 32-byte `polyseed_store` representation (accepted by
    /// `from_storage`). Encrypted storage returns `None` so SLIP-39 hashes its
    /// full 32-byte payload instead of surfacing a ciphertext-level seed check.
    pub fn storage_secret(storage: &[u8]) -> Option<&[u8]> {
        Self::validate_storage_any(storage)
            .ok()
            .filter(|(_, _, features)| features & ENCRYPTED == 0)
            .map(|(s, _, _)| &s[..])
    }

    /// Parse and checksum-verify a 16-word phrase before any passphrase prompt.
    pub fn parse_phrase(
        input: &str,
        coin: Coin,
        lang: Option<Language>,
    ) -> Result<CheckedPhrase, PhraseError> {
        crate::scrubbed(|| {
            let norm = nfkd(input);
            let mut words = [""; NUM_WORDS];
            let mut count = 0usize;
            for w in norm.split_whitespace() {
                if count < NUM_WORDS {
                    words[count] = w;
                }
                count += 1;
            }
            if count != NUM_WORDS {
                return Err(PhraseError::WordCount(count));
            }
            let mut found: Option<(Zeroizing<[u16; NUM_WORDS]>, Language)> = None;
            for l in Language::ALL
                .into_iter()
                .filter(|l| lang.is_none_or(|chosen| chosen == *l))
            {
                let mut idx = Zeroizing::new([0u16; NUM_WORDS]);
                let mut ok = true;
                for (i, w) in words.iter().enumerate() {
                    match l.find(w) {
                        Some(v) => idx[i] = v as u16,
                        None => {
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok {
                    continue;
                }
                if let Some((old, _)) = &found {
                    if **old != *idx {
                        return Err(PhraseError::MultipleLanguages);
                    }
                } else {
                    found = Some((idx, l));
                }
            }
            let (mut poly, language) = found.ok_or(PhraseError::UnknownLanguage)?;
            poly[1] ^= coin.0;
            if eval(&poly) != 0 {
                return Err(PhraseError::Checksum);
            }
            let mut secret = Box::new(Zeroizing::new([0u8; SECRET_LEN]));
            let (birthday, features) = poly_to_data(&poly, &mut secret);
            if features & RESERVED != 0 {
                return Err(PhraseError::UnsupportedFeature);
            }
            Ok(CheckedPhrase {
                secret,
                birthday,
                features,
                language,
            })
        })
    }

    pub fn decode(
        input: &str,
        coin: Coin,
        lang: Option<Language>,
        passphrase: Option<&[u8]>,
    ) -> Res<(Polyseed, Language, bool)> {
        Polyseed::parse_phrase(input, coin, lang)
            .map_err(|e| e.to_string())?
            .finish(passphrase)
    }

    /// Decode a Monero 16-word phrase (unencrypted or passphrase-encrypted,
    /// preserving encryption as-is) for `polyseed encode` re-encoding,
    /// returning `(Polyseed, detected_language)` and pointing non-Monero or
    /// ambiguous-language phrases to `sidecar polyseed decode`.
    pub fn from_monero_phrase_any(input: &str) -> Res<(Polyseed, Language)> {
        let checked = Polyseed::parse_phrase(input, Coin::MONERO, None).map_err(|e| match e {
            PhraseError::Checksum => {
                "Polyseed checksum mismatch (mistyped phrase, or non-Monero coin — use `sidecar polyseed decode --coin COIN`)".into()
            }
            PhraseError::MultipleLanguages => {
                "Polyseed phrase matches multiple languages; decode first with `sidecar polyseed decode --language LANG`".into()
            }
            e => e.to_string(),
        })?;
        let (p, lang, _) = checked.finish_no_decrypt();
        Ok((p, lang))
    }

    /// Decode an unencrypted Monero 16-word phrase for `polyseed encode`
    /// re-encoding, returning `(Polyseed, detected_language)`
    /// and pointing encrypted, non-Monero or ambiguous-language phrases to
    /// `sidecar polyseed decode`.
    pub fn from_unencrypted_monero_phrase(
        input: &str,
    ) -> Result<(Polyseed, Language), UnencryptedPhraseError> {
        let (p, lang) =
            Self::from_monero_phrase_any(input).map_err(UnencryptedPhraseError::Invalid)?;
        if p.is_encrypted() {
            return Err(UnencryptedPhraseError::Encrypted);
        }
        Ok((p, lang))
    }
}

fn nfkd(s: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(s.len() * 18 + 4));
    let cap0 = out.capacity();
    for c in s.nfkd() {
        out.push(c);
    }
    debug_assert_eq!(out.capacity(), cap0, "nfkd buffer reallocated");
    out
}

fn mul2(x: u16) -> u16 {
    const TABLE: [u16; 8] = [5, 7, 1, 3, 13, 15, 9, 11];
    if x < 1024 {
        2 * x
    } else {
        TABLE[usize::from(x % 8)] + 16 * ((x - 1024) / 8)
    }
}

fn eval(poly: &[u16; NUM_WORDS]) -> u16 {
    let mut result = poly[NUM_WORDS - 1];
    for i in (0..NUM_WORDS - 1).rev() {
        result = mul2(result) ^ poly[i];
    }
    result
}

fn data_to_poly(
    secret: &[u8; SECRET_LEN],
    birthday: u16,
    features: u8,
) -> Zeroizing<[u16; NUM_WORDS]> {
    let mut poly = Zeroizing::new([0u16; NUM_WORDS]);
    let extra_val = (u32::from(features) << DATE_BITS) | u32::from(birthday);
    let mut extra_bits = 15u32;
    let mut word_bits = 0u32;
    let mut word_val = 0u32;
    let mut secret_idx = 0usize;
    let mut secret_val = u32::from(secret[0]);
    let mut secret_bits = 8u32;
    let mut seed_rem_bits = 142u32;
    for slot in poly.iter_mut().skip(1) {
        while word_bits < 10 {
            if secret_bits == 0 {
                secret_idx += 1;
                secret_bits = seed_rem_bits.min(8);
                secret_val = u32::from(secret[secret_idx]);
                seed_rem_bits -= secret_bits;
            }
            let chunk_bits = secret_bits.min(10 - word_bits);
            secret_bits -= chunk_bits;
            word_bits += chunk_bits;
            word_val <<= chunk_bits;
            word_val |= (secret_val >> secret_bits) & ((1u32 << chunk_bits) - 1);
        }
        word_val <<= 1;
        extra_bits -= 1;
        word_val |= (extra_val >> extra_bits) & 1;
        *slot = word_val as u16;
        word_val = 0;
        word_bits = 0;
    }
    poly
}

fn poly_to_data(poly: &[u16; NUM_WORDS], secret: &mut [u8; SECRET_LEN]) -> (u16, u8) {
    secret.fill(0);
    let mut extra_val = 0u32;
    let mut word_bits;
    let mut word_val;
    let mut secret_idx = 0usize;
    let mut secret_bits = 0u32;
    for &word in poly.iter().skip(1) {
        extra_val = (extra_val << 1) | u32::from(word & 1);
        word_val = u32::from(word >> 1);
        word_bits = 10;
        while word_bits > 0 {
            if secret_bits == 8 {
                secret_idx += 1;
                secret_bits = 0;
            }
            let chunk_bits = word_bits.min(8 - secret_bits);
            word_bits -= chunk_bits;
            let chunk_mask = (1u32 << chunk_bits) - 1;
            if chunk_bits < 8 {
                secret[secret_idx] <<= chunk_bits;
            }
            secret[secret_idx] |= ((word_val >> word_bits) & chunk_mask) as u8;
            secret_bits += chunk_bits;
        }
    }
    ((extra_val & 1023) as u16, (extra_val >> DATE_BITS) as u8)
}

fn pbkdf2_into(password: &[u8], salt: &[u8], out: &mut [u8; 32]) {
    use hmac::digest::FixedOutput;
    let base = <Hmac<Sha256> as KeyInit>::new_from_slice(password).expect("HMAC takes any key");
    let mut m = base.clone();
    m.update(salt);
    m.update(&1u32.to_be_bytes());
    let mut u = Zeroizing::new([0u8; 32]);
    m.finalize_into((&mut u[..]).try_into().expect("32 bytes"));
    *out = *u;
    for _ in 1..KDF_ITERATIONS {
        let mut m = base.clone();
        m.update(&u[..]);
        m.finalize_into((&mut u[..]).try_into().expect("32 bytes"));
        for (a, b) in out.iter_mut().zip(u.iter()) {
            *a ^= b;
        }
    }
}

fn crypt(secret: &mut [u8; SECRET_LEN], features: &mut u8, passphrase: &[u8]) {
    let salt = b"POLYSEED mask\0\xff\xff";
    let mut mask = Zeroizing::new([0u8; 32]);
    pbkdf2_into(passphrase, salt, &mut mask);
    for (s, m) in secret.iter_mut().zip(mask.iter()) {
        *s ^= m;
    }
    secret[18] &= 0x3f;
    *features ^= ENCRYPTED;
}

pub fn birthday_from_time(time: u64) -> Res<u16> {
    if time < EPOCH {
        return Err("Polyseed birthday is before 2021-11-01 12:00 UTC".into());
    }
    let index = (time - EPOCH) / TIME_STEP;
    if index > 1023 {
        return Err("Polyseed birthday is beyond its representable range".into());
    }
    Ok(index as u16)
}

/// Map a calendar date (`2021-11-01` ..= `2107-03-03`) at `00:00:00 UTC` to its
/// Polyseed birthday index `0..=1023`, clamping `2021-11-01` (whose midnight UTC
/// precedes `EPOCH` by 12 hours) to `0` so the decoded birthday never exceeds
/// the start of the given UTC date (except `2021-11-01` itself, which starts at
/// `EPOCH = 2021-11-01 12:00:00 UTC`).
pub fn birthday_from_date(year: i32, month: u32, day: u32) -> Res<u16> {
    if !(2021..=2107).contains(&year) {
        return Err("Polyseed birthday year must be 2021..=2107".into());
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=12).contains(&month)
        || day == 0
        || day > days[(month.saturating_sub(1).min(11)) as usize]
    {
        return Err("invalid Polyseed birthday date".into());
    }
    if (year, month, day) == (2021, 11, 1) {
        return Ok(0);
    }
    let y = year - i32::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = month as i32 + if month > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day as i32 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    if days < 0 {
        return Err("Polyseed birthday is before 2021-11-01".into());
    }
    birthday_from_time((days as u64) * 86_400)
}

/// Map a calendar month (`2021-11` ..= `2107-03`) to the Polyseed birthday
/// index at `YYYY-MM-01 00:00:00 UTC`, ensuring the decoded birthday is on or
/// before the start of that month (clamped to `EPOCH` for `2021-11`).
pub fn birthday_from_month(year: i32, month: u32) -> Res<u16> {
    if !(1..=12).contains(&month) {
        return Err("invalid Polyseed birthday month".into());
    }
    if (year, month) < (2021, 11) || (year, month) > (2107, 3) {
        return Err("Polyseed birthday month must be 2021-11..=2107-03".into());
    }
    birthday_from_date(year, month, 1)
}

pub fn birthday_date(time: u64) -> (i32, u32, u32) {
    let z = (time / 86_400) as i32 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (mp + if mp < 10 { 3 } else { -9 }) as u32;
    y += i32::from(m <= 2);
    (y, m, d)
}

// ------------------------------------------------ Monero Keccak-256 & Addresses

fn wide64(b: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    let mut w = Zeroizing::new([0u8; 64]);
    w[..32].copy_from_slice(b);
    w
}

/// Original pre-NIST Keccak-256 (`0x01` domain byte, rate 136 B = 17 u64 words),
/// matching `crypto::cn_fast_hash` / `keccak(..., 32)` in `monero/src/crypto/keccak.c`.
pub fn keccak256(data: &[u8], out: &mut [u8; 32]) {
    const RC: [u64; 24] = [
        0x0000000000000001,
        0x0000000000008082,
        0x800000000000808a,
        0x8000000080008000,
        0x000000000000808b,
        0x0000000080000001,
        0x8000000080008081,
        0x8000000000008009,
        0x000000000000008a,
        0x0000000000000088,
        0x0000000080008009,
        0x000000008000000a,
        0x000000008000808b,
        0x800000000000008b,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x000000000000800a,
        0x800000008000000a,
        0x8000000080008081,
        0x8000000000008080,
        0x0000000080000001,
        0x8000000080008008,
    ];
    const PILN: [usize; 24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];
    const ROTC: [u32; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    fn permute(st: &mut [u64; 25]) {
        for &rc in &RC {
            let mut bc = [0u64; 5];
            for i in 0..5 {
                bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
            }
            for i in 0..5 {
                let t = bc[(i + 4) % 5] ^ bc[(i + 1) % 5].rotate_left(1);
                for j in (0..25).step_by(5) {
                    st[j + i] ^= t;
                }
            }
            let mut t = st[1];
            for i in 0..24 {
                let j = PILN[i];
                let next = st[j];
                st[j] = t.rotate_left(ROTC[i]);
                t = next;
            }
            for j in (0..25).step_by(5) {
                let row = [st[j], st[j + 1], st[j + 2], st[j + 3], st[j + 4]];
                for i in 0..5 {
                    st[j + i] ^= !row[(i + 1) % 5] & row[(i + 2) % 5];
                }
            }
            st[0] ^= rc;
        }
    }

    const RATE: usize = 136;
    let mut st = Zeroizing::new([0u64; 25]);
    let (blocks, rem) = data.as_chunks::<RATE>();
    for block in blocks {
        for (i, word) in block.as_chunks::<8>().0.iter().enumerate() {
            st[i] ^= u64::from_le_bytes(*word);
        }
        permute(&mut st);
    }
    let mut last = Zeroizing::new([0u8; RATE]);
    last[..rem.len()].copy_from_slice(rem);
    last[rem.len()] ^= 0x01;
    last[RATE - 1] ^= 0x80;
    for (i, word) in last.as_chunks::<8>().0.iter().enumerate() {
        st[i] ^= u64::from_le_bytes(*word);
    }
    permute(&mut st);
    for (i, dst) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        *dst = st[i].to_le_bytes();
    }
}

/// Monero block-Base58 address encoding (`monero/src/common/base58.cpp`):
/// `tag` (18 = mainnet standard `4…`, 42 = mainnet subaddress `8…`) ||
/// `spend_pub` (32 B) || `view_pub` (32 B) || `keccak256[..4]` -> 95 chars.
pub fn monero_encode_address(tag: u8, spend_pub: &[u8; 32], view_pub: &[u8; 32]) -> String {
    const ALPHA: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const ENC_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];
    fn encode_block(block: &[u8], out: &mut String) {
        let mut num = 0u64;
        for &b in block {
            num = (num << 8) | u64::from(b);
        }
        let len = ENC_SIZES[block.len()];
        let mut chars = [b'1'; 11];
        let mut idx = len;
        while num > 0 {
            idx -= 1;
            chars[idx] = ALPHA[(num % 58) as usize];
            num /= 58;
        }
        out.push_str(std::str::from_utf8(&chars[..len]).expect("ASCII Base58"));
    }

    let mut raw = [0u8; 69];
    raw[0] = tag;
    raw[1..33].copy_from_slice(spend_pub);
    raw[33..65].copy_from_slice(view_pub);
    let mut chk = [0u8; 32];
    keccak256(&raw[..65], &mut chk);
    raw[65..69].copy_from_slice(&chk[..4]);

    let mut out = String::with_capacity(95);
    for chunk in raw[..64].as_chunks::<8>().0 {
        encode_block(chunk, &mut out);
    }
    encode_block(&raw[64..69], &mut out);
    debug_assert_eq!(out.len(), 95);
    out
}

/// Monero private spend and view scalars from a 32-byte seed (`recovery_key`).
fn monero_scalars_from_seed(seed: &[u8; 32]) -> (Scalar, Scalar) {
    let b = Scalar::from_bytes_mod_order_wide(&wide64(seed));
    let mut b_bytes = Zeroizing::new(b.to_bytes());
    let mut a_hash = Zeroizing::new([0u8; 32]);
    keccak256(&b_bytes[..], &mut a_hash);
    b_bytes.zeroize();
    let a = Scalar::from_bytes_mod_order_wide(&wide64(&a_hash));
    (b, a)
}

/// Derive Monero mainnet `(major, minor)` address from a 32-byte seed (`recovery_key`).
pub fn monero_address_from_seed(seed: &[u8; 32], major: u32, minor: u32) -> String {
    let (mut b, mut a) = monero_scalars_from_seed(seed);
    let big_b = ED25519_BASEPOINT_TABLE * &b;
    b.zeroize();

    let (tag, spend_pt, view_pt) = if major == 0 && minor == 0 {
        let big_a = ED25519_BASEPOINT_TABLE * &a;
        a.zeroize();
        (18u8, big_b, big_a)
    } else {
        // m = Hs("SubAddr\0" || a || u32_le(major) || u32_le(minor))
        let a_bytes = Zeroizing::new(a.to_bytes());
        let mut sub_in = Zeroizing::new([0u8; 8 + 32 + 8]);
        sub_in[..8].copy_from_slice(b"SubAddr\0");
        sub_in[8..40].copy_from_slice(&a_bytes[..]);
        drop(a_bytes);
        sub_in[40..44].copy_from_slice(&major.to_le_bytes());
        sub_in[44..48].copy_from_slice(&minor.to_le_bytes());
        let mut m_hash = Zeroizing::new([0u8; 32]);
        keccak256(&sub_in[..], &mut m_hash);
        let mut m = Scalar::from_bytes_mod_order_wide(&wide64(&m_hash));
        let big_d = big_b + (ED25519_BASEPOINT_TABLE * &m);
        m.zeroize();
        let big_c = a * big_d;
        a.zeroize();
        (42u8, big_d, big_c)
    };
    let d_bytes = spend_pt.compress().to_bytes();
    let c_bytes = view_pt.compress().to_bytes();
    monero_encode_address(tag, &d_bytes, &c_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wordlists() {
        for l in Language::ALL {
            assert_eq!(l.words().len(), 2048);
            assert_eq!(Language::parse(l.name).unwrap(), l);
            assert_eq!(Language::parse(l.native).unwrap(), l);
            for &code in l.codes {
                assert_eq!(Language::parse(code).unwrap(), l, "{code}");
                assert_eq!(
                    Language::parse(&code.to_ascii_uppercase()).unwrap(),
                    l,
                    "{code}"
                );
            }
        }
    }

    #[test]
    fn roundtrip_and_passphrase() {
        let mut secret = [0x42u8; SECRET_LEN];
        secret[18] = 0x02;
        let p = Polyseed::new(&secret, 213, 5).unwrap();
        for lang in Language::ALL {
            for pass in [None, Some(&b"TREZOR"[..])] {
                let phrase = p.encode(Coin::MONERO, lang, pass);
                let (q, got_lang, encrypted) =
                    Polyseed::decode(&phrase, Coin::MONERO, None, pass).unwrap();
                assert_eq!(q.secret(), p.secret());
                assert_eq!((q.birthday, q.features), (213, 5));
                assert_eq!(got_lang, lang);
                assert_eq!(encrypted, pass.is_some());
            }
        }
    }

    #[test]
    fn reference_phrases_and_mask() {
        let phrase = "raven tail swear infant grief assist regular lamp duck valid someone little harsh puppy airport language";
        let (p, lang, encrypted) = Polyseed::decode(phrase, Coin::MONERO, None, None).unwrap();
        assert_eq!(lang, Language::ENGLISH);
        assert!(!encrypted);
        assert_eq!(&*p.encode(Coin::MONERO, Language::ENGLISH, None), phrase);
        // Official C test_keygen1 inputs: secret = dd76..33 (padded to 32B), birthday = 1, features = 0, coin = MONERO
        assert_eq!(
            p.secret(),
            &[
                0xdd, 0x76, 0xe7, 0x35, 0x9a, 0x0d, 0xed, 0x37, 0xcd, 0x0f, 0xf0, 0xf3, 0xc8, 0x29,
                0xa5, 0xae, 0x01, 0x67, 0x33,
            ]
        );
        assert_eq!((p.birthday, p.features), (1, 0));
        assert_ne!(&**p.keygen(Coin::MONERO), &**p.keygen(Coin(1)));
        let abbreviated =
            "rave tail swea infan grie assi regul lamp duck vali some litt hars pupp airp langua";
        assert_eq!(
            Polyseed::decode(abbreviated, Coin::MONERO, None, None)
                .unwrap()
                .0
                .secret(),
            p.secret()
        );
        assert!(Polyseed::decode(phrase, Coin(1), None, None).is_err());
        let spanish = "eje fin parte célebre tabú pestaña lienzo puma prisión hora regalo lengua existir lápiz lote sonoro";
        let plain = "eje fin parte celebre tabu pestana lienzo puma prision hora regalo lengua existir lapiz lote sonoro";
        let (a, la, _) = Polyseed::decode(spanish, Coin::MONERO, None, None).unwrap();
        let (b, _, _) = Polyseed::decode(plain, Coin::MONERO, None, None).unwrap();
        assert_eq!(la.name, "Spanish");
        assert_eq!(a.secret(), b.secret());
        let es_abbrev =
            "eje fin part cele tabu pest lien puma pris hora rega leng exis lapi lote sono";
        let es_abbrev_accent = "eje fin part ce\u{301}le tabu\u{301} pestan\u{303} lien puma prisio\u{301} hora rega leng exis la\u{301}pi lote sono";
        assert_eq!(
            Polyseed::decode(es_abbrev, Coin::MONERO, None, None)
                .unwrap()
                .0
                .secret(),
            a.secret()
        );
        assert_eq!(
            Polyseed::decode(es_abbrev_accent, Coin::MONERO, None, None)
                .unwrap()
                .0
                .secret(),
            a.secret()
        );
        // Reject invalid suffixes / short <4-char abbreviations (C reference tests.c):
        assert!(Polyseed::decode("ravexxx tail swea infan grie assi regul lamp duck vali some litt hars pupp airp langua", Coin::MONERO, None, None).is_err());
        assert!(Polyseed::decode("raven tail swear infantile grief assist regular lamp duck valid someone little harsh puppy airport language", Coin::MONERO, None, None).is_err());
        assert!(Polyseed::decode(
            "eje fin part cele tab pest lien puma pris hora rega leng exis lapi lote sono",
            Coin::MONERO,
            None,
            None
        )
        .is_err());
        // Ambiguous Romance-language phrase (g_phrase_es_mult): rejected on auto-detect, accepted with explicit Spanish:
        let es_mult =
            "impo sort usua cabi venu nobl oliv clim cont barr marc auto prod vaca torn fati";
        let mult_err = Polyseed::decode(es_mult, Coin::MONERO, None, None)
            .err()
            .unwrap();
        assert!(mult_err.contains("multiple languages"), "{mult_err}");
        let es_lang = Language::parse("Spanish").unwrap();
        assert!(Polyseed::decode(es_mult, Coin::MONERO, Some(es_lang), None).is_ok());
        // Chinese Simplified + Traditional matching identical indices (g_phrase_zh_mult): auto-detect succeeds and both explicit languages match:
        let zh_mult = "殊 福 女 塞 答 追 看 拌 招 梯 享 箭 童 血 群 腿";
        let (zh_auto, _, _) = Polyseed::decode(zh_mult, Coin::MONERO, None, None).unwrap();
        let (zh_s, _, _) = Polyseed::decode(
            zh_mult,
            Coin::MONERO,
            Some(Language::parse("Chinese (Simplified)").unwrap()),
            None,
        )
        .unwrap();
        let (zh_t, _, _) = Polyseed::decode(
            zh_mult,
            Coin::MONERO,
            Some(Language::parse("Chinese (Traditional)").unwrap()),
            None,
        )
        .unwrap();
        assert_eq!(zh_auto.secret(), zh_s.secret());
        assert_eq!(zh_s.secret(), zh_t.secret());
        assert_eq!(
            (zh_s.birthday, zh_s.features),
            (zh_t.birthday, zh_t.features)
        );
        // Official C g_store_long_phrase vector (tests.c): 32-byte polyseed_store/load roundtrip + bit-flip rejection:
        let store_long: [u8; STORAGE_LEN] = [
            0x50, 0x4f, 0x4c, 0x59, 0x53, 0x45, 0x45, 0x44, 0x08, 0x00, 0xc6, 0xcc, 0x79, 0x60,
            0x39, 0x22, 0xf1, 0xb9, 0x60, 0x8b, 0x22, 0xc3, 0x90, 0xe7, 0x79, 0x0e, 0x4c, 0x70,
            0x39, 0xff, 0x36, 0x76,
        ];
        let loaded = Polyseed::from_storage(&store_long).unwrap();
        assert_eq!((loaded.birthday, loaded.features), (8, 0));
        assert_eq!(&**loaded.to_storage(), &store_long);
        let mut s1 = **p.to_storage();
        assert_eq!(Polyseed::from_storage(&s1).unwrap().secret(), p.secret());
        for i in 0..STORAGE_LEN {
            for bit in 0..8 {
                s1[i] ^= 1u8 << bit;
                assert!(Polyseed::from_storage(&s1).is_err(), "byte {i} bit {bit}");
                assert!(
                    Polyseed::storage_secret(&s1).is_none(),
                    "byte {i} bit {bit}"
                );
                s1[i] ^= 1u8 << bit;
            }
        }
        // Structurally valid storage with ENCRYPTED (0x10) or RESERVED (0x08) feature bits
        // must be rejected by both `from_storage` and `storage_secret`; `from_storage_any`
        // accepts non-reserved encrypted records and rejects RESERVED:
        for feat in [ENCRYPTED, RESERVED, ENCRYPTED | 5, ENCRYPTED | RESERVED] {
            let poly = data_to_poly(&p.secret, p.birthday, feat);
            let checksum = eval(&poly);
            let mut flagged = s1;
            let v1 = (u16::from(feat) << DATE_BITS) | p.birthday;
            flagged[8..10].copy_from_slice(&v1.to_le_bytes());
            let v2 = STORAGE_FOOTER | checksum;
            flagged[30..32].copy_from_slice(&v2.to_le_bytes());
            assert!(Polyseed::from_storage(&flagged).is_err());
            assert!(Polyseed::storage_secret(&flagged).is_none());
            assert_eq!(
                Polyseed::from_storage_any(&flagged).is_ok(),
                feat & RESERVED == 0
            );
        }
        let mut mask = Zeroizing::new([0u8; 32]);
        pbkdf2_into(b"password", b"POLYSEED mask\0\xff\xff", &mut mask);
        assert_eq!(
            &mask[..],
            &[
                0x88, 0x67, 0x77, 0xde, 0x23, 0x64, 0x1e, 0x21, 0xa0, 0xfd, 0x25, 0x2d, 0x37, 0xa9,
                0xd0, 0x6b, 0x2d, 0x87, 0xfd, 0x1f, 0x3c, 0x8c, 0x00, 0x16, 0x24, 0xe9, 0x09, 0xb3,
                0x1f, 0x2c, 0x9b, 0xe5,
            ]
        );
    }

    #[test]
    fn dice() {
        let p = Polyseed::from_dice(&"11111 ".repeat(12), 213, 5).unwrap();
        assert_eq!(
            p.secret(),
            &[
                0x4d, 0x52, 0xfc, 0x92, 0x8d, 0xd7, 0x0b, 0x24, 0xa8, 0xef, 0xb2, 0x85, 0x66, 0x95,
                0xfd, 0x95, 0x91, 0x14, 0x19
            ]
        );
        assert_eq!(
            p.secret(),
            Polyseed::from_dice(&"1".repeat(60), 213, 5)
                .unwrap()
                .secret()
        );
        assert!(Polyseed::from_dice(&"1".repeat(61), 213, 5).is_ok());
        assert!(Polyseed::from_dice(&"1".repeat(59), 213, 5).is_err());
        assert!(Polyseed::from_dice(&format!("{}0", "1".repeat(60)), 213, 5).is_err());
    }

    #[test]
    #[should_panic(expected = "encrypted")]
    fn keygen_panics_on_encrypted_record() {
        let enc = Polyseed::new_encrypted(&[2u8; 19], 213, 21).unwrap();
        let _ = enc.keygen(Coin::MONERO);
    }

    #[test]
    #[should_panic(expected = "already-encrypted")]
    fn encode_with_passphrase_panics_on_encrypted_record() {
        let enc = Polyseed::new_encrypted(&[2u8; 19], 213, 21).unwrap();
        let _ = enc.encode(Coin::MONERO, Language::ENGLISH, Some(b"pass"));
    }

    #[test]
    fn birthday() {
        assert_eq!(birthday_from_date(2021, 11, 1).unwrap(), 0);
        assert_eq!(birthday_from_month(2021, 11).unwrap(), 0);
        assert_eq!(birthday_from_month(2026, 2).unwrap(), 51);
        assert_eq!(birthday_from_month(2026, 3).unwrap(), 51);
        assert_eq!(birthday_from_month(2026, 12).unwrap(), 60);
        assert_eq!(birthday_from_month(2107, 3).unwrap(), 1023);
        assert_eq!(birthday_from_date(2107, 3, 3).unwrap(), 1023);
        assert!(birthday_from_date(2107, 3, 4).is_err());
        let p = birthday_from_time(EPOCH + 213 * TIME_STEP).unwrap();
        assert_eq!(p, 213);
        assert_eq!(birthday_date(EPOCH), (2021, 11, 1));
        assert!(birthday_from_date(2021, 10, 31).is_err());
        assert!(birthday_from_date(2023, 2, 29).is_err());
        assert_eq!(birthday_date(EPOCH + 1023 * TIME_STEP), (2107, 2, 1));
        assert!(birthday_from_time(EPOCH + 1024 * TIME_STEP).is_err());
        assert!(birthday_from_month(2021, 10).is_err());
        assert!(birthday_from_month(2107, 4).is_err());
        assert!(birthday_from_month(2025, 0).is_err());
        assert!(birthday_from_month(2025, 13).is_err());
        let p213 = Polyseed::new(&[0u8; 19], 213, 0).unwrap();
        assert_eq!(p213.birthday_utc(), (2039, 8, 2, 13, 18));
        // Floor invariant: for every valid YYYY-MM after 2021-11, the decoded
        // birthday timestamp is <= YYYY-MM-01 00:00:00 UTC.
        let (mut y, mut m) = (2021, 12);
        while (y, m) <= (2107, 3) {
            let idx = birthday_from_month(y, m).unwrap();
            assert_eq!(birthday_from_date(y, m, 1).unwrap(), idx);
            let decoded = EPOCH + u64::from(idx) * TIME_STEP;
            let (dy, dm, dd) = birthday_date(decoded);
            assert!(
                (dy, dm, dd) <= (y, m, 1),
                "{y:04}-{m:02} -> idx {idx} decoded to {dy:04}-{dm:02}-{dd:02}"
            );
            if (dy, dm, dd) == (y, m, 1) {
                assert_eq!(decoded % 86_400, 0);
            }
            m += 1;
            if m == 13 {
                m = 1;
                y += 1;
            }
        }
    }

    #[test]
    fn monero_scalar_and_addresses() {
        // Feather / Cake wallet throwaway test vector:
        let phrase = "usage future win what siege time horse old visit speed toy cable topple vague convince exclude";
        let (p, _, _) = Polyseed::decode(phrase, Coin::MONERO, None, None).unwrap();
        let key_hex: String = p
            .keygen(Coin::MONERO)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let scalar_hex: String = p
            .keygen_scalar(Coin::MONERO)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            key_hex,
            "40e0836966fcfd9948be72da9454b6ce052953aa8c6f27a56320803858ef83f2"
        );
        assert_eq!(
            scalar_hex,
            "5d751cf7da2dea70b98df04d89b0a595042953aa8c6f27a56320803858ef8302"
        );

        // Monero unit test vector (`monero/tests/unit_tests/base58.cpp:470`):
        let spend_pub: [u8; 32] = [
            0xf7, 0x24, 0xbc, 0x5c, 0x6c, 0xfb, 0xb9, 0xd9, 0x76, 0x02, 0xc3, 0x00, 0x42, 0x3a,
            0x2f, 0x28, 0x64, 0x18, 0x74, 0x51, 0x3a, 0x03, 0x57, 0x78, 0xa0, 0xc1, 0x77, 0x8d,
            0x83, 0x32, 0x01, 0xe9,
        ];
        let view_pub: [u8; 32] = [
            0x22, 0x09, 0x39, 0x68, 0x9e, 0xdf, 0x1a, 0xbd, 0x5b, 0xc1, 0xd0, 0x31, 0xf7, 0x3e,
            0xcd, 0x6c, 0x99, 0x3a, 0xdd, 0x66, 0xd6, 0x80, 0x88, 0x70, 0x45, 0x6a, 0xfe, 0xb8,
            0xe7, 0xee, 0xb6, 0x8d,
        ];
        assert_eq!(
            monero_encode_address(18, &spend_pub, &view_pub),
            "4AzKEX4gXdJdNeM6dfiBFL7kqund3HYGvMBF3ttsNd9SfzgYB6L7ep1Yg1osYJzLdaKAYSLVh6e6jKnAuzj3bw1oGy9kXCb"
        );

        let a00 = p.monero_address(0, 0);
        let a01 = p.monero_address(0, 1);
        let a10 = p.monero_address(1, 0);
        assert!(a00.starts_with('4') && a00.len() == 95, "{a00}");
        assert!(a01.starts_with('8') && a01.len() == 95, "{a01}");
        assert!(
            a10.starts_with('8') && a10.len() == 95 && a10 != a01,
            "{a10}"
        );
    }
}
