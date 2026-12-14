//! Official Polyseed key-generation and passphrase-encryption vectors.
//!
//! Source: ../polyseed/tests/test_vectors.json, copied byte-for-byte into
//! tests/data so this crate's test suite remains self-contained.

use sidecar::polyseed::{Coin, Language, Polyseed, SECRET_LEN};
use unicode_normalization::UnicodeNormalization;

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    s.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&[hi, lo]| {
            let digit = |b: u8| (b as char).to_digit(16).expect("hex vector") as u8;
            digit(hi) << 4 | digit(lo)
        })
        .collect()
}

fn hex_string(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn official_keygen_vectors() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("data/polyseed_test_vectors.json")).unwrap();
    let cases = vectors["keygen"].as_array().unwrap();
    assert_eq!(cases.len(), 3);

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let secret = hex(case["secret_hex"].as_str().unwrap());
        assert_eq!(secret.len(), SECRET_LEN, "{name}");
        let birthday = case["birthday"].as_u64().unwrap() as u16;
        let features = case["features"].as_u64().unwrap() as u8;
        let coin = Coin(case["coin"].as_u64().unwrap() as u16);
        let p = Polyseed::new(&secret, birthday, features).unwrap();

        assert_eq!(
            hex_string(&p.keygen(coin)[..]),
            case["key_hex"].as_str().unwrap(),
            "{name}: keygen"
        );

        let mnemonic = case["mnemonic_english"].as_str().unwrap();
        assert_eq!(
            &*p.encode(coin, Language::ENGLISH, None),
            mnemonic,
            "{name}: encode"
        );
        let (decoded, language, encrypted) =
            Polyseed::decode(mnemonic, coin, Some(Language::ENGLISH), None).unwrap();
        assert_eq!(decoded.secret(), secret, "{name}: decode secret");
        assert_eq!(
            (decoded.birthday, decoded.features),
            (birthday, features),
            "{name}: metadata"
        );
        assert_eq!(language, Language::ENGLISH, "{name}: language");
        assert!(!encrypted, "{name}: encryption flag");
    }
}

#[test]
fn official_passphrase_encryption_vectors() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("data/polyseed_test_vectors.json")).unwrap();
    let cases = vectors["encryption"].as_array().unwrap();
    assert_eq!(cases.len(), 4);

    for case in cases {
        let name = case["name"].as_str().unwrap();
        let secret = hex(case["secret_hex"].as_str().unwrap());
        let birthday = case["birthday"].as_u64().unwrap() as u16;
        let features = case["features_before"].as_u64().unwrap() as u8;
        let coin = Coin(case["coin"].as_u64().unwrap() as u16);
        let passphrase = case["passphrase"]
            .as_str()
            .unwrap()
            .nfkd()
            .collect::<String>();
        let p = Polyseed::new(&secret, birthday, features).unwrap();

        assert_eq!(
            &*p.encode(coin, Language::ENGLISH, None),
            case["mnemonic_english"].as_str().unwrap(),
            "{name}: unencrypted mnemonic"
        );
        let encrypted_mnemonic = case["encrypted_mnemonic_english"].as_str().unwrap();
        assert_eq!(
            &*p.encode(coin, Language::ENGLISH, Some(passphrase.as_bytes())),
            encrypted_mnemonic,
            "{name}: encrypted mnemonic"
        );

        let checked =
            Polyseed::parse_phrase(encrypted_mnemonic, coin, Some(Language::ENGLISH)).unwrap();
        assert!(checked.is_encrypted(), "{name}: encrypted feature flag");
        let (decoded, language, encrypted) = checked.finish(Some(passphrase.as_bytes())).unwrap();
        assert!(encrypted, "{name}: decryption report");
        assert_eq!(decoded.secret(), secret, "{name}: decrypted secret");
        assert_eq!(
            (decoded.birthday, decoded.features),
            (birthday, features),
            "{name}: metadata"
        );
        assert_eq!(language, Language::ENGLISH, "{name}: language");

        // The expected encrypted mnemonic also commits to encrypted_secret_hex;
        // re-encoding after decryption must reproduce the unencrypted vector.
        assert_eq!(
            &*decoded.encode(coin, Language::ENGLISH, None),
            case["mnemonic_english"].as_str().unwrap(),
            "{name}: decrypted re-encoding"
        );
    }
}
