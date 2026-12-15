//! SLIP-0039 against the official test vectors
//! (trezor/python-shamir-mnemonic vectors.json; passphrase "TREZOR").

use sidecar::slip39::{
    combine, generate, generate_groups, passphrase_from_master, Collector, Progress, Share,
};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn official_vectors() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("data/slip39_vectors.json")).unwrap();
    let mut n = 0;
    for case in v.as_array().unwrap() {
        let desc = case[0].as_str().unwrap();
        let ms: Vec<&str> = case[1]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap())
            .collect();
        let want = case[2].as_str().unwrap();
        let got = combine(&ms, b"TREZOR");
        if want.is_empty() {
            assert!(
                got.is_err(),
                "{desc}: expected an error, got {:?}",
                got.map(|g| hex(&g))
            );
        } else {
            let got = got.unwrap_or_else(|e| panic!("{desc}: {e}"));
            assert_eq!(hex(&got), want, "{desc}");
        }
        n += 1;
    }
    assert_eq!(n, 45);
}

#[test]
fn every_valid_share_reencodes_identically() {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("data/slip39_vectors.json")).unwrap();
    for case in v.as_array().unwrap() {
        if case[2].as_str().unwrap().is_empty() {
            continue;
        }
        for m in case[1].as_array().unwrap() {
            let m = m.as_str().unwrap();
            assert_eq!(&*Share::parse(m).unwrap().mnemonic(), m);
        }
    }
}

#[test]
fn generate_and_collect_any_subset() {
    let master = [7u8; 16];
    let shares = generate(3, 5, &master).unwrap();
    assert_eq!(shares.len(), 5);
    // extendable flag clear, for pre-2024 tools (e.g. iancoleman.io/slip39)
    assert!(shares.iter().all(|s| !Share::parse(s).unwrap().ext));
    assert!(shares.iter().all(|s| s.split(' ').count() == 20));
    for subset in [[0, 1, 2], [0, 2, 4], [4, 3, 1]] {
        let mut c = Collector::new();
        for (k, &i) in subset.iter().enumerate() {
            let p = c.add(Share::parse(&shares[i]).unwrap()).unwrap();
            assert_eq!(matches!(p, Progress::Complete), k == 2);
        }
        assert_eq!(&c.finish(b"").unwrap()[..], &master);
    }
    // a duplicate is refused and leaves the collector usable
    let mut c = Collector::new();
    c.add(Share::parse(&shares[0]).unwrap()).unwrap();
    assert!(c.add(Share::parse(&shares[0]).unwrap()).is_err());
    assert!(c.finish(b"").is_err(), "1 of 3 is not enough");
    // another set is refused
    let other = generate(3, 5, &master).unwrap();
    assert!(c.add(Share::parse(&other[1]).unwrap()).is_err());
    assert_eq!(&*passphrase_from_master(&[0xab, 0x01]), "ab01");
}

#[test]
fn generate_multi_group_passphrase_extendable() {
    let master = [0x42u8; 32];
    let shares =
        generate_groups(2, &[(2, 3), (1, 2), (2, 2)], &master, b"TREZOR", true, 2).unwrap();
    assert_eq!(shares.len(), 7);
    for (i, s) in shares.iter().enumerate() {
        let p = Share::parse(s).unwrap();
        assert!(p.ext && p.e == 2 && p.gt == 2 && p.g == 3);
        assert_eq!(usize::from(p.group), [0, 0, 0, 1, 1, 2, 2][i]);
    }
    // Two members of group 1 plus one member of the 1/2 group 2 meet GT=2.
    let got = combine(&[&shares[2], &shares[0], &shares[3]], b"TREZOR").unwrap();
    assert_eq!(&got[..], &master);
    assert!(combine(&[&shares[2], &shares[0], &shares[3]], b"wrong").unwrap()[..] != master);
    assert!(combine(&[&shares[0], &shares[1]], b"TREZOR").is_err());
    // Printed multi-group labels can be piped straight back.
    let labeled = format!("share g1 1/3: {}", *shares[0]);
    assert_eq!(&*Share::parse(&labeled).unwrap().mnemonic(), &*shares[0]);
    assert!(generate_groups(3, &[(2, 3)], &master, b"", false, 1).is_err());
    assert!(generate_groups(1, &[(2, 3)], &master, b"", false, 16).is_err());
    assert!(generate_groups(1, &[(1, 2)], &master, b"", false, 1).is_err());

    // Multi-block Feistel round function (`h > 32`, i.e. 66..=128-byte master secrets):
    // 1. Pinned 1-of-1 reference vectors (66 B non-extendable, `h = 33`, and 128 B
    //    extendable, `h = 64`; passphrase "TREZOR", `e = 0`) computed independently
    //    via OpenSSL/Python `hashlib.pbkdf2_hmac`:
    let want_66: Vec<u8> = (0..66usize)
        .map(|i| (i as u8).wrapping_mul(37) ^ 0xa5)
        .collect();
    let share_66 = "cleanup painting academic academic debris center cluster bolt prize peasant \
        curly deploy bucket plot findings glad pleasure envelope yield science reaction elite \
        clinic bulb pupal meaning steady gross moisture identify angel move clock crowd flash \
        pipeline chemical aunt verify ladle arcade blue expand isolate friendly disease bracelet \
        bumpy capital being guard upgrade valuable sunlight guard race playoff swing iris python";
    assert_eq!(&combine(&[share_66], b"TREZOR").unwrap()[..], &want_66[..]);

    let want_128: Vec<u8> = (0..128usize)
        .map(|i| (i as u8).wrapping_mul(37) ^ 0xa5)
        .collect();
    let share_128 = "raisin therapy academic academic adjust pitch velvet bishop born image \
        teacher cowboy vexed grill mobile born story slice material vexed exact ordinary merchant \
        visual fumes window taught finger soul shrimp erode blue acne prayer fridge force garden \
        decision custody material necklace include album smoking symbolic true owner greatest \
        juice false rebuild desert dance swimming famous usher become segment exclude exclude \
        excuse tidy herald speak mother often fancy behavior thank lips adjust obesity skin junk \
        blessing seafood either rumor squeeze justice sack check episode pile inmate campus pitch \
        sister museum rhyme emission peanut rival raisin friar corner unwrap plunge mineral \
        threaten medal piece physics document debut license calcium genius slim payment";
    assert_eq!(
        &combine(&[share_128], b"TREZOR").unwrap()[..],
        &want_128[..]
    );

    // 2. Threshold split/combine roundtrips across multi-block lengths:
    for len in [66usize, 96, 128] {
        let big: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(37) ^ 0xa5)
            .collect();
        let big_shares = generate_groups(1, &[(2, 3)], &big, b"TREZOR", false, 0).unwrap();
        let rec = combine(&[&big_shares[0], &big_shares[2]], b"TREZOR").unwrap();
        assert_eq!(&rec[..], &big[..], "len {len}");
    }
}

#[test]
fn typos_are_caught_per_share() {
    let s = generate(2, 3, &[1u8; 16]).unwrap();
    let mut w: Vec<&str> = s[0].split(' ').collect();
    // swap two words: RS1024 detects any error in up to 3 words
    w.swap(5, 6);
    let e = Share::parse(&w.join(" ")).err().unwrap();
    assert!(e.contains("checksum"), "{e}");
    let mut w: Vec<&str> = s[0].split(' ').collect();
    w[7] = "notaword";
    let e = Share::parse(&w.join(" ")).err().unwrap();
    assert!(e.contains("word 8"), "{e}");
    // 4-letter prefixes are accepted, in any case, as is a `share I/N: ` label
    let short: Vec<String> = s[1]
        .split(' ')
        .map(|x| x[..4.min(x.len())].to_uppercase())
        .collect();
    assert_eq!(&*Share::parse(&short.join(" ")).unwrap().mnemonic(), &*s[1]);
    assert_eq!(
        &*Share::parse(&format!("share 2/3: {}", *s[1]))
            .unwrap()
            .mnemonic(),
        &*s[1]
    );

    // A single wrong SLIP-39 word is located by 1-based position across
    // header words (0, 1), metadata words (2, 3), value words, and checksum words!
    let s33 = generate(1, 1, &[0x42u8; 32]).unwrap();
    let orig: Vec<&str> = s33[0].split(' ').collect();
    assert_eq!(orig.len(), 33);
    for pos in [0, 1, 2, 3, 10, 25, 30, 32] {
        let mut bad = orig.clone();
        bad[pos] = if orig[pos] == "academic" {
            "acid"
        } else {
            "academic"
        };
        let e = Share::parse(&bad.join(" ")).err().unwrap();
        assert!(
            e.contains(&format!("word {} looks mistyped", pos + 1)),
            "pos {pos}: {e}"
        );
    }
}
