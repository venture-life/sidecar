//! Standalone CLI contract tests. Secrets use the non-TTY piped-input path.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

fn run(args: &[&str], stdin: &str) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_sidecar"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = c.stdin.take().unwrap().write_all(stdin.as_bytes());
    c.wait_with_output().unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

struct Tmp(PathBuf);
impl Tmp {
    fn new(tag: &str) -> Self {
        let d = std::env::temp_dir().join(format!("sidecar-cli-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }
    fn p(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Standalone `sidecar slip39 split|combine`:
///   - 1/1 default (33 words for 32 B, 59 words for 64 B) + T/N splits;
///   - accepts hex, base64(url), typed keys, `--in`, and `--raw`;
///   - `combine` outputs hex (default), `--b64`, or `--binary`, and accepts
///     4-letter prefixes as well as `share I/N: ` labels directly;
///   - check XXXX matches across split and combine;
///   - odd / <16 B / >128 B secrets and 1/N (N>1) refused cleanly.
#[test]
fn slip39_sidecar() {
    let t = Tmp::new("slip39");

    // 1. 32-byte Ed25519 seed (RFC 8032 test 1): 1/1 default -> 33 words -> hex / b64 / binary
    let seed_hex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    let seed_b64u = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
    let o = run(&["slip39", "split"], &format!("{seed_hex}\n"));
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(
        stderr(&o)
            .contains("encoded 32 bytes (256 bits) as 1/1 SLIP-39 share (33 words), check 644d"),
        "{}",
        stderr(&o)
    );
    let share1 = String::from_utf8(o.stdout).unwrap();
    assert!(!share1.starts_with("share "), "{share1}");
    assert_eq!(share1.split_whitespace().count(), 33, "{share1}");

    // Recover with 4-letter uppercase prefixes -> exact hex, b64url, and binary
    let short1: String = share1
        .split_whitespace()
        .map(|w| w[..4.min(w.len())].to_uppercase())
        .collect::<Vec<_>>()
        .join(" ");
    let rec = run(&["slip39", "combine"], &format!("{short1}\n"));
    assert_eq!(code(&rec), 0, "{}", stderr(&rec));
    assert_eq!(rec.stdout, seed_hex.as_bytes());
    assert!(
        stderr(&rec).contains("recovered 32 bytes (256 bits), check 644d"),
        "{}",
        stderr(&rec)
    );

    let rec_b64 = run(&["slip39", "combine", "--b64"], &share1);
    assert_eq!(code(&rec_b64), 0, "{}", stderr(&rec_b64));
    assert_eq!(rec_b64.stdout, seed_b64u.as_bytes());

    let bin_file = t.p("seed.bin");
    let rec_bin = run(&["slip39", "combine", "--binary", "-o", &bin_file], &share1);
    assert_eq!(code(&rec_bin), 0, "{}", stderr(&rec_bin));
    assert_eq!(std::fs::read(&bin_file).unwrap().len(), 32);

    // 2. `--raw --in FILE` (64-byte secret -> 59 words, 2/3 split) & labeled lines piped directly back
    let raw64: Vec<u8> = (0u8..64).collect();
    let raw64_hex: String = raw64.iter().map(|b| format!("{b:02x}")).collect();
    let raw_in = t.p("raw64.bin");
    std::fs::write(&raw_in, &raw64).unwrap();
    let o = run(
        &[
            "slip39", "split", "--split", "2/3", "--in", &raw_in, "--raw",
        ],
        "",
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(
        stderr(&o).contains("split 64 bytes (512 bits) into 2/3 SLIP-39 shares (59 words each)"),
        "{}",
        stderr(&o)
    );
    let lines: Vec<String> = String::from_utf8(o.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.len(), 3);
    assert!(lines[0].starts_with("share 1/3: "));
    // Feed the labeled lines straight into `combine` (no sed needed!)
    let c = run(
        &["slip39", "combine"],
        &format!("{}\n{}\n", lines[2], lines[0]),
    );
    assert_eq!(code(&c), 0, "{}", stderr(&c));
    assert_eq!(c.stdout, raw64_hex.as_bytes());

    // 3. Typed key input (`ed25519:...`)
    let typed = format!("ed25519:{seed_b64u}\n");
    let o = run(&["slip39", "split"], &typed);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(
        run(&["slip39", "combine"], &String::from_utf8_lossy(&o.stdout)).stdout,
        seed_hex.as_bytes()
    );

    // 4. Single-word typo pinpoints the mistyped word number!
    let mut words: Vec<&str> = share1.split_whitespace().collect();
    words[6] = if words[6] == "academic" {
        "acid"
    } else {
        "academic"
    };
    let bad = run(&["slip39", "combine"], &format!("{}\n", words.join(" ")));
    assert_eq!(code(&bad), 1);
    assert!(
        stderr(&bad).contains("word 7 looks mistyped"),
        "{}",
        stderr(&bad)
    );

    // 5. Refusals: 1/N (N>1), odd byte lengths, < 16 bytes, > 128 bytes, existing -o
    assert_eq!(code(&run(&["slip39", "split", "--split", "1/3"], "")), 2);
    assert_eq!(
        code(&run(&["slip39", "combine", "--b64", "--binary"], "")),
        2
    );
    for bad_len in [14usize, 15, 17, 31, 33, 130] {
        let h = "ab".repeat(bad_len);
        let o = run(&["slip39", "split"], &format!("{h}\n"));
        assert_eq!(code(&o), 1, "len {bad_len}");
        assert!(
            stderr(&o).contains("even length"),
            "len {bad_len}: {}",
            stderr(&o)
        );
    }
    assert_eq!(
        code(&run(&["slip39", "combine", "-o", &bin_file], &share1)),
        1
    );

    // 6. `--random`, `--dice`, and `--bytes` on `slip39 split`:
    let rnd_default = run(
        &[
            "slip39",
            "split",
            "--random",
            "--split",
            "2/3",
            "--passphrase",
        ],
        "s39-pass\ns39-pass\n",
    );
    assert_eq!(code(&rnd_default), 0, "{}", stderr(&rnd_default));
    assert!(
        stderr(&rnd_default).contains("generated and split 32 bytes (256 bits) into 2/3 SLIP-39 shares (33 words each), check "),
        "{}",
        stderr(&rnd_default)
    );
    let rnd_lines: Vec<String> = String::from_utf8(rnd_default.stdout)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let rnd_rec = run(
        &["slip39", "combine", "--passphrase"],
        &format!("{}\n{}\ns39-pass\n", rnd_lines[0], rnd_lines[2]),
    );
    assert_eq!(code(&rnd_rec), 0, "{}", stderr(&rnd_rec));
    assert_eq!(rnd_rec.stdout.len(), 64); // 32 B hex

    // `--random --bytes 128` works (full SLIP-39 range), while `--dice --bytes 66` is refused:
    let rnd_128 = run(&["slip39", "split", "--random", "--bytes", "128"], "");
    assert_eq!(code(&rnd_128), 0, "{}", stderr(&rnd_128));
    assert!(
        stderr(&rnd_128).contains("generated 128 bytes (1024 bits) as 1/1 SLIP-39 share"),
        "{}",
        stderr(&rnd_128)
    );
    let dice_over = run(&["slip39", "split", "--dice", "--bytes", "66"], "");
    assert_eq!(code(&dice_over), 2);
    assert!(
        stderr(&dice_over).contains("--dice supports --bytes 16..=64"),
        "{}",
        stderr(&dice_over)
    );

    // `--dice` default 32 B (>= 100 rolls) + passphrase, and `--dice --bytes 16` (>= 50 rolls):
    let rolls_100 = "12345 ".repeat(20);
    let dice_32 = run(
        &["slip39", "split", "--dice", "--passphrase"],
        &format!("{rolls_100}\ndice-pass\ndice-pass\n"),
    );
    assert_eq!(code(&dice_32), 0, "{}", stderr(&dice_32));
    let want_dice_32 = "009d141cae4adfbe0a00397e1db74bb24b8977ace220caf703a455cf96212c92";
    let want_dice_chk =
        sidecar::keys::check_bytes(&sidecar::keys::import_bytes(want_dice_32).unwrap());
    assert!(
        stderr(&dice_32).contains(&format!(
            "generated 32 bytes (256 bits) as 1/1 SLIP-39 share (33 words), check {want_dice_chk}"
        )),
        "{}",
        stderr(&dice_32)
    );
    let dice_32_rec = run(
        &[
            "slip39",
            "combine",
            "--passphrase",
            "--check",
            &want_dice_chk,
        ],
        &format!("{}dice-pass\n", String::from_utf8(dice_32.stdout).unwrap()),
    );
    assert_eq!(code(&dice_32_rec), 0, "{}", stderr(&dice_32_rec));
    assert_eq!(dice_32_rec.stdout, want_dice_32.as_bytes());

    let dice_16 = run(
        &["slip39", "split", "--dice", "--bytes", "16"],
        &format!("{}\n", "6".repeat(50)),
    );
    assert_eq!(code(&dice_16), 0, "{}", stderr(&dice_16));
    assert!(stderr(&dice_16).contains("generated 16 bytes (128 bits)"));
    assert_eq!(
        code(&run(
            &["slip39", "split", "--dice", "--bytes", "16"],
            &format!("{}\n", "6".repeat(49))
        )),
        1
    );
    assert_eq!(
        code(&run(
            &["slip39", "split", "--dice"],
            &format!("{}\n", "6".repeat(99))
        )),
        1
    );

    // Flag conflicts on `slip39 split`:
    for bad_args in [
        &["slip39", "split", "--bytes", "32"][..],
        &["slip39", "split", "--random", "--dice"],
        &["slip39", "split", "--random", "--raw"],
        &["slip39", "split", "--dice", "--raw"],
        &["slip39", "split", "--random", "--in", &bin_file],
        &["slip39", "split", "--dice", "--in", &bin_file],
        &["slip39", "split", "--random", "--bytes", "15"],
        &["slip39", "split", "--random", "--bytes", "31"],
        &["slip39", "split", "--random", "--bytes", "130"],
        &["slip39", "split", "--random", "--bytes", "032"],
    ] {
        assert_eq!(code(&run(bad_args, "")), 2, "{bad_args:?}");
    }
}

/// Standalone Polyseed CLI: all input/output forms, metadata, languages, and checks.
#[test]
fn polyseed_sidecar() {
    let t = Tmp::new("polyseed");
    let raw: Vec<u8> = (0u8..19).collect();
    let raw_hex = "000102030405060708090a0b0c0d0e0f101112";
    let raw_file = t.p("poly.bin");
    std::fs::write(&raw_file, &raw).unwrap();
    let e = run(
        &[
            "polyseed",
            "encode",
            "--in",
            &raw_file,
            "--raw",
            "--birthday",
            "index:213",
            "--features",
            "5",
            "--passphrase",
        ],
        "Café\nCafé\n",
    );
    assert_eq!(code(&e), 0, "{}", stderr(&e));
    let phrase = String::from_utf8(e.stdout.clone()).unwrap();
    assert_eq!(phrase.split_whitespace().count(), 16);
    assert!(
        stderr(&e).contains("birthday index:213 / 2039-08 (starts 2039-08-02 13:18 UTC)"),
        "{}",
        stderr(&e)
    );
    assert!(
        stderr(&e).ends_with(
            "warning: birthday index:213 starts at 2039-08-02 13:18 UTC (in the future); do not fund this wallet before then, or use --birthday now\n"
        ),
        "{}",
        stderr(&e)
    );
    assert!(
        stderr(&e).contains("features 5, encrypted true, check"),
        "{}",
        stderr(&e)
    );
    // `--no-decrypt` preserves encrypted payloads only for self-describing formats (`poly`,
    // `storage`, `storage-binary`), omits any Polyseed `check`, and roundtrips cleanly through
    // SLIP-39 (which hashes the full 32-byte `polyseed_store`) and `polyseed encode`:
    for format in ["poly", "storage", "storage-binary"] {
        let protected = run(&["polyseed", "decode", "--format", format], &phrase);
        assert_eq!(code(&protected), 2);
        assert!(
            stderr(&protected).contains(
                "Polyseed phrase is passphrase-protected; use --passphrase or --no-decrypt"
            ),
            "{format}: {}",
            stderr(&protected)
        );
    }
    for format in [
        "key", "spendkey", "viewkey", "address", "hex", "b64", "binary",
    ] {
        let protected = run(&["polyseed", "decode", "--format", format], &phrase);
        assert_eq!(code(&protected), 2);
        assert!(
            stderr(&protected)
                .contains("Polyseed phrase is passphrase-protected; use --passphrase\n"),
            "{format}: {}",
            stderr(&protected)
        );
        let invalid = run(
            &["polyseed", "decode", "--no-decrypt", "--format", format],
            &phrase,
        );
        assert_eq!(code(&invalid), 2);
        assert!(
            stderr(&invalid)
                .contains("--no-decrypt requires --format poly, storage or storage-binary"),
            "{format}: {}",
            stderr(&invalid)
        );
    }
    assert_eq!(
        code(&run(
            &["polyseed", "decode", "--no-decrypt", "--check", "0000"],
            &phrase
        )),
        2
    );
    let enc_poly_out = run(&["polyseed", "decode", "--no-decrypt"], &phrase);
    assert_eq!(code(&enc_poly_out), 0, "{}", stderr(&enc_poly_out));
    let enc_poly_err = stderr(&enc_poly_out);
    assert!(
        enc_poly_err.contains("features 5, encrypted true\n") && !enc_poly_err.contains("check"),
        "{enc_poly_err}"
    );
    let encrypted_poly = String::from_utf8(enc_poly_out.stdout).unwrap();
    assert!(
        encrypted_poly.starts_with("poly:213:21:"),
        "{encrypted_poly}"
    );
    let enc_storage_out = run(
        &["polyseed", "decode", "--no-decrypt", "--format", "storage"],
        &phrase,
    );
    assert_eq!(code(&enc_storage_out), 0, "{}", stderr(&enc_storage_out));
    assert!(!stderr(&enc_storage_out).contains("check"));
    let encrypted_storage =
        sidecar::keys::import_bytes(std::str::from_utf8(&enc_storage_out.stdout).unwrap()).unwrap();
    assert_eq!(&encrypted_storage[..8], b"POLYSEED");
    assert_eq!(
        u16::from_le_bytes([encrypted_storage[8], encrypted_storage[9]]),
        (21 << 10) | 213
    );
    let enc_store_file = t.p("encrypted.store");
    let enc_store_bin = run(
        &[
            "polyseed",
            "decode",
            "--no-decrypt",
            "--format",
            "storage-binary",
            "-o",
            &enc_store_file,
        ],
        &phrase,
    );
    assert_eq!(code(&enc_store_bin), 0, "{}", stderr(&enc_store_bin));
    assert_eq!(
        std::fs::read(&enc_store_file).unwrap(),
        &encrypted_storage[..]
    );
    // SLIP-39 on encrypted `poly` / `polyseed_store` checks the whole 32-byte payload:
    let enc_s39_check = sidecar::keys::check_bytes(&encrypted_storage);
    assert_ne!(
        enc_s39_check,
        sidecar::keys::check_bytes(&encrypted_storage[10..29])
    );
    let enc_s39 = run(&["slip39", "split"], &encrypted_poly);
    assert_eq!(code(&enc_s39), 0, "{}", stderr(&enc_s39));
    assert!(
        stderr(&enc_s39).contains(&format!("check {enc_s39_check}")),
        "{}",
        stderr(&enc_s39)
    );
    let enc_combined = run(
        &["slip39", "combine", "--check", &enc_s39_check],
        &String::from_utf8(enc_s39.stdout).unwrap(),
    );
    assert_eq!(code(&enc_combined), 0, "{}", stderr(&enc_combined));
    let enc_storage_hex: String = encrypted_storage
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(enc_combined.stdout, enc_storage_hex.as_bytes());
    // `polyseed encode` restores the exact encrypted phrase from encrypted `poly` or `polyseed_store`
    // without prompting for a passphrase and without surfacing a Polyseed `check`:
    for enc_in in [&encrypted_poly, &format!("{enc_storage_hex}\n")] {
        let re = run(&["polyseed", "encode"], enc_in);
        assert_eq!(code(&re), 0, "{}", stderr(&re));
        assert_eq!(re.stdout, phrase.as_bytes());
        assert!(
            stderr(&re).contains("features 5, encrypted true\n") && !stderr(&re).contains("check"),
            "{}",
            stderr(&re)
        );
        let dbl = run(
            &["polyseed", "encode", "--passphrase"],
            &format!("{enc_in}x\nx\n"),
        );
        assert_eq!(code(&dbl), 2);
        assert!(
            stderr(&dbl).contains("already passphrase-encrypted; omit --passphrase"),
            "{}",
            stderr(&dbl)
        );
    }
    let re_raw = run(
        &["polyseed", "encode", "--in", &enc_store_file, "--raw"],
        "",
    );
    assert_eq!(code(&re_raw), 0, "{}", stderr(&re_raw));
    assert_eq!(re_raw.stdout, phrase.as_bytes());
    let d = run(
        &["polyseed", "decode", "--passphrase"],
        &format!("{phrase}Cafe\u{301}\n"),
    );
    assert_eq!(code(&d), 0, "{}", stderr(&d));
    let typed = String::from_utf8(d.stdout).unwrap().trim().to_owned();
    assert!(typed.starts_with("poly:213:5:"), "{typed}");
    let h = run(
        &["polyseed", "decode", "--passphrase", "--format", "hex"],
        &format!("{phrase}Cafe\u{301}\n"),
    );
    assert_eq!(h.stdout, format!("{raw_hex}\n").as_bytes());
    let k = run(
        &["polyseed", "decode", "--passphrase", "--format", "key"],
        &format!("{phrase}Cafe\u{301}\n"),
    );
    assert_eq!(code(&k), 0, "{}", stderr(&k));
    let want_key: String = sidecar::polyseed::Polyseed::new(&raw, 213, 5)
        .unwrap()
        .keygen(sidecar::polyseed::Coin::MONERO)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(k.stdout, format!("{want_key}\n").as_bytes());
    let b64 = run(
        &["polyseed", "decode", "--passphrase", "--format", "b64"],
        &format!("{phrase}Cafe\u{301}\n"),
    );
    let want_b64 = String::from_utf8(sidecar::keys::base64url_encode(&raw).to_vec()).unwrap();
    assert_eq!(b64.stdout, format!("{want_b64}\n").as_bytes());
    let want_storage = sidecar::polyseed::Polyseed::new(&raw, 213, 5)
        .unwrap()
        .to_storage();
    let storage = run(
        &["polyseed", "decode", "--passphrase", "--format", "storage"],
        &format!("{phrase}Café\n"),
    );
    assert_eq!(code(&storage), 0, "{}", stderr(&storage));
    let want_storage_b64 =
        String::from_utf8(sidecar::keys::base64url_encode(&want_storage[..]).to_vec()).unwrap();
    assert_eq!(storage.stdout, format!("{want_storage_b64}\n").as_bytes());
    let storage_file = t.p("decoded.store");
    let storage_binary = run(
        &[
            "polyseed",
            "decode",
            "--passphrase",
            "--format",
            "storage-binary",
            "-o",
            &storage_file,
        ],
        &format!("{phrase}Café\n"),
    );
    assert_eq!(code(&storage_binary), 0, "{}", stderr(&storage_binary));
    assert_eq!(std::fs::read(&storage_file).unwrap(), &want_storage[..]);
    let binary_file = t.p("decoded.bin");
    let binary = run(
        &[
            "polyseed",
            "decode",
            "--passphrase",
            "--format",
            "binary",
            "-o",
            &binary_file,
        ],
        &format!("{phrase}Cafe\u{301}\n"),
    );
    assert_eq!(code(&binary), 0, "{}", stderr(&binary));
    assert_eq!(std::fs::read(&binary_file).unwrap(), raw);
    let wrong = run(
        &["polyseed", "decode", "--passphrase"],
        &format!("{phrase}wrong\n"),
    );
    assert_eq!(code(&wrong), 0); // Polyseed has no authentication; check XXXX differs
    assert_ne!(wrong.stdout, format!("{typed}\n").as_bytes());
    let poly_chk = sidecar::keys::check_bytes(&raw);
    let chk_ok = run(
        &[
            "polyseed",
            "decode",
            "--passphrase",
            "--check",
            &poly_chk.to_uppercase(),
        ],
        &format!("{phrase}Cafe\u{301}\n"),
    );
    assert_eq!(code(&chk_ok), 0, "{}", stderr(&chk_ok));
    assert_eq!(chk_ok.stdout, format!("{typed}\n").as_bytes());
    let chk_bad_out = t.p("bad-chk-poly.txt");
    let chk_bad = run(
        &[
            "polyseed",
            "decode",
            "--passphrase",
            "--check",
            &poly_chk,
            "-o",
            &chk_bad_out,
        ],
        &format!("{phrase}wrong\n"),
    );
    assert_eq!(code(&chk_bad), 1);
    assert!(chk_bad.stdout.is_empty() && !std::path::Path::new(&chk_bad_out).exists());
    assert!(
        stderr(&chk_bad).contains("check mismatch"),
        "{}",
        stderr(&chk_bad)
    );
    assert_eq!(
        code(&run(&["polyseed", "decode", "--check", "zzzz"], "")),
        2
    );
    // Language short codes & native names (`--language zh_s`, `--language español`, `--language ja`):
    let zh = run(
        &["polyseed", "encode", "--language", "zh_s"],
        &format!("{typed}\n"),
    );
    assert_eq!(code(&zh), 0, "{}", stderr(&zh));
    let zh_dec = run(
        &["polyseed", "decode", "--language", "中文(简体)"],
        &String::from_utf8(zh.stdout).unwrap(),
    );
    assert_eq!(code(&zh_dec), 0, "{}", stderr(&zh_dec));
    assert_eq!(zh_dec.stdout, format!("{typed}\n").as_bytes());
    // Ephemeral `--random` generation (no stdin, supports `--passphrase`, conflicts with `--in` / `--raw`):
    let rnd = run(
        &[
            "polyseed",
            "encode",
            "--random",
            "--birthday",
            "2026-02",
            "--features",
            "3",
            "--passphrase",
        ],
        "ephem\nephem\n",
    );
    assert_eq!(code(&rnd), 0, "{}", stderr(&rnd));
    assert!(stderr(&rnd).contains("generated Polyseed, coin monero, language English, birthday index:51 / 2026-02 (starts 2026-01-31 18:44 UTC), features 3, encrypted true"), "{}", stderr(&rnd));
    let rnd_phrase = String::from_utf8(rnd.stdout).unwrap();
    let rnd_dec = run(
        &["polyseed", "decode", "--passphrase"],
        &format!("{rnd_phrase}ephem\n"),
    );
    assert_eq!(code(&rnd_dec), 0, "{}", stderr(&rnd_dec));
    assert!(
        stderr(&rnd_dec)
            .contains("birthday index:51 / 2026-02 (starts 2026-01-31 18:44 UTC), features 3"),
        "{}",
        stderr(&rnd_dec)
    );
    assert!(String::from_utf8_lossy(&rnd_dec.stdout).starts_with("poly:51:3:"));
    assert_eq!(
        code(&run(&["polyseed", "encode", "--random", "--raw"], "")),
        2
    );
    assert_eq!(
        code(&run(
            &["polyseed", "encode", "--random", "--in", &raw_file],
            ""
        )),
        2
    );

    // Dice: SHA-256(domain || canonical digits), first 19 bytes, canonicalized; 60 is only the minimum.
    let dice_rolls = "11111 ".repeat(12);
    let dice = run(
        &[
            "polyseed",
            "encode",
            "--dice",
            "--birthday",
            "index:213",
            "--features",
            "5",
        ],
        &dice_rolls,
    );
    assert_eq!(code(&dice), 0, "{}", stderr(&dice));
    let dice_secret = [
        0x4d, 0x52, 0xfc, 0x92, 0x8d, 0xd7, 0x0b, 0x24, 0xa8, 0xef, 0xb2, 0x85, 0x66, 0x95, 0xfd,
        0x95, 0x91, 0x14, 0x19,
    ];
    let dice_want = sidecar::polyseed::Polyseed::new(&dice_secret, 213, 5)
        .unwrap()
        .encode(
            sidecar::polyseed::Coin::MONERO,
            sidecar::polyseed::Language::ENGLISH,
            None,
        );
    assert_eq!(dice.stdout, format!("{}\n", *dice_want).as_bytes());
    assert!(
        stderr(&dice).contains("generated Polyseed"),
        "{}",
        stderr(&dice)
    );
    let compact = run(
        &[
            "polyseed",
            "encode",
            "--dice",
            "--birthday",
            "index:213",
            "--features",
            "5",
        ],
        &"1".repeat(60),
    );
    assert_eq!(compact.stdout, dice.stdout);
    assert_eq!(
        code(&run(&["polyseed", "encode", "--dice"], &"1".repeat(61))),
        0
    );
    let short_dice = run(&["polyseed", "encode", "--dice"], &"1".repeat(59));
    assert_eq!(code(&short_dice), 1);
    assert!(
        stderr(&short_dice).contains("at least 60"),
        "{}",
        stderr(&short_dice)
    );
    assert_eq!(
        code(&run(
            &["polyseed", "encode", "--dice"],
            &format!("{}0", "1".repeat(60))
        )),
        1
    );
    assert_eq!(
        code(&run(&["polyseed", "encode", "--dice", "--random"], "")),
        2
    );
    assert_eq!(
        code(&run(&["polyseed", "encode", "--dice", "--raw"], "")),
        2
    );
    assert_eq!(
        code(&run(
            &["polyseed", "encode", "--dice", "--in", &raw_file],
            ""
        )),
        2
    );
    assert_eq!(code(&run(&["polyseed", "decode"], &phrase)), 2);
    assert_eq!(
        code(&run(
            &["polyseed", "decode", "--coin", "aeon"],
            &format!("{phrase}poly-pass\n")
        )),
        1
    );

    let derived_typed = typed.clone();
    let e2 = run(&["polyseed", "encode"], &derived_typed);
    assert_eq!(code(&e2), 0, "{}", stderr(&e2));
    let plain_phrase = String::from_utf8(e2.stdout).unwrap();
    let no_decrypt_plain = run(&["polyseed", "decode", "--no-decrypt"], &plain_phrase);
    assert_eq!(code(&no_decrypt_plain), 0, "{}", stderr(&no_decrypt_plain));
    assert_eq!(
        no_decrypt_plain.stdout,
        format!("{derived_typed}\n").as_bytes()
    );
    assert!(
        stderr(&no_decrypt_plain).contains(
            "note: --no-decrypt: phrase is not passphrase-protected; payload was already unencrypted"
        ) && stderr(&no_decrypt_plain).contains(&format!("check {poly_chk}")),
        "{}",
        stderr(&no_decrypt_plain)
    );
    let d2 = run(&["polyseed", "decode"], &plain_phrase);
    assert_eq!(d2.stdout, format!("{derived_typed}\n").as_bytes());
    assert_eq!(
        code(&run(
            &["polyseed", "decode", "--passphrase"],
            &format!("{plain_phrase}x\n")
        )),
        2
    );

    let mut bad = raw.clone();
    bad[18] = 0x42;
    let bad_file = t.p("bad-poly.bin");
    std::fs::write(&bad_file, bad).unwrap();
    // Bare 19-byte secrets (hex, base64url, or --raw binary) require an explicit `--birthday`:
    for bare_no_bday in [
        run(&["polyseed", "encode"], &format!("{raw_hex}\n")),
        run(&["polyseed", "encode"], &format!("{want_b64}\n")),
        run(&["polyseed", "encode", "--in", &raw_file, "--raw"], ""),
    ] {
        assert_eq!(code(&bare_no_bday), 2);
        assert!(
            stderr(&bare_no_bday)
                .contains("bare 19-byte Polyseed secret has no birthday; pass --birthday WHEN"),
            "{}",
            stderr(&bare_no_bday)
        );
    }
    let masked = run(
        &[
            "polyseed",
            "encode",
            "--in",
            &bad_file,
            "--raw",
            "--birthday",
            "now",
        ],
        "",
    );
    assert_eq!(code(&masked), 0, "{}", stderr(&masked));
    assert!(
        stderr(&masked).contains("cleared the top two bits of byte 18"),
        "{}",
        stderr(&masked)
    );
    let masked_hex = run(
        &["polyseed", "decode", "--format", "hex"],
        &String::from_utf8(masked.stdout).unwrap(),
    );
    assert_eq!(
        masked_hex.stdout,
        b"000102030405060708090a0b0c0d0e0f101102\n"
    );
    let huge_text = t.p("huge-poly.txt");
    std::fs::write(&huge_text, format!("{raw_hex}{}", " ".repeat(4100))).unwrap();
    let huge_res = run(&["polyseed", "encode", "--in", &huge_text], "");
    assert_eq!(code(&huge_res), 1);
    assert!(
        stderr(&huge_res).contains("too large"),
        "{}",
        stderr(&huge_res)
    );
    let long_raw = t.p("long-poly.bin");
    std::fs::write(&long_raw, [0u8; 33]).unwrap();
    let long_res = run(&["polyseed", "encode", "--in", &long_raw, "--raw"], "");
    assert_eq!(code(&long_res), 1);
    assert!(
        stderr(&long_res).contains("exceeds 32 bytes"),
        "{}",
        stderr(&long_res)
    );
    let wrong_len_raw = t.p("wrong-len-poly.bin");
    std::fs::write(&wrong_len_raw, [0u8; 20]).unwrap();
    assert_eq!(
        code(&run(
            &["polyseed", "encode", "--in", &wrong_len_raw, "--raw"],
            ""
        )),
        1
    );
    let wrong_len_text = run(&["polyseed", "encode"], &"00".repeat(64));
    assert_eq!(code(&wrong_len_text), 1);
    assert!(stderr(&wrong_len_text).contains("got 64 bytes\nText input can also be a typed poly record or a 16-word Monero phrase (with --passphrase, --coin or --language)"), "{}", stderr(&wrong_len_text));
    let bad_text = run(&["polyseed", "encode"], "not-hex-or-base64!");
    assert_eq!(code(&bad_text), 1);
    assert!(
        stderr(&bad_text).contains("neither hex nor base64\nText input can also be a typed poly record or a 16-word Monero phrase (with --passphrase, --coin or --language)"),
        "{}",
        stderr(&bad_text)
    );

    // SLIP-39 roundtrip of a `poly` key via Polyseed's official 32-byte `polyseed_store` format:
    let s39 = run(
        &["slip39", "split", "--split", "2/3"],
        &format!("{typed}\n"),
    );
    assert_eq!(code(&s39), 0, "{}", stderr(&s39));
    assert!(
        stderr(&s39).contains("32 bytes (256 bits) into 2/3 SLIP-39 shares (33 words each)"),
        "{}",
        stderr(&s39)
    );
    assert!(
        stderr(&s39).contains(&format!("check {poly_chk}")),
        "{}",
        stderr(&s39)
    );
    let two_shares: String = String::from_utf8(s39.stdout)
        .unwrap()
        .lines()
        .take(2)
        .map(|l| format!("{l}\n"))
        .collect();
    let combined = run(&["slip39", "combine", "--check", &poly_chk], &two_shares);
    assert_eq!(code(&combined), 0, "{}", stderr(&combined));
    assert!(
        stderr(&combined).contains(&format!("check {poly_chk}")),
        "{}",
        stderr(&combined)
    );
    let combined_hex = String::from_utf8(combined.stdout).unwrap();
    assert_eq!(combined_hex.len(), 64);
    let raw_storage_split = run(&["slip39", "split"], &combined_hex);
    assert_eq!(
        code(&raw_storage_split),
        0,
        "{}",
        stderr(&raw_storage_split)
    );
    assert!(
        stderr(&raw_storage_split).contains(&format!("check {poly_chk}")),
        "{}",
        stderr(&raw_storage_split)
    );
    let raw_storage_combined = run(
        &["slip39", "combine", "--check", &poly_chk],
        &String::from_utf8(raw_storage_split.stdout).unwrap(),
    );
    assert_eq!(
        code(&raw_storage_combined),
        0,
        "{}",
        stderr(&raw_storage_combined)
    );
    assert_eq!(raw_storage_combined.stdout, combined_hex.as_bytes());
    // `polyseed encode` restores the exact phrase (secret + birthday 213 + features 5) from the 32-byte storage hex:
    let e_from_s39 = run(
        &["polyseed", "encode", "--passphrase"],
        &format!("{combined_hex}\nCafé\nCafé\n"),
    );
    assert_eq!(code(&e_from_s39), 0, "{}", stderr(&e_from_s39));
    assert_eq!(e_from_s39.stdout, phrase.as_bytes());
    // Refuses metadata override on 32-byte storage input:
    assert_eq!(
        code(&run(
            &["polyseed", "encode", "--birthday", "now"],
            &format!("{combined_hex}\n")
        )),
        2
    );
    // Leading zeros rejected on CLI `--birthday index:` / `--features`:
    assert_eq!(
        code(&run(
            &["polyseed", "encode", "--birthday", "index:0213"],
            ""
        )),
        1
    );
    assert_eq!(
        code(&run(&["polyseed", "encode", "--features", "05"], "")),
        2
    );
    // Overlong NFKD passphrase (>= 576 bytes) rejected:
    let long_pp = "a".repeat(576);
    let overlong_pp = run(
        &[
            "polyseed",
            "encode",
            "--in",
            &raw_file,
            "--raw",
            "--birthday",
            "index:213",
            "--passphrase",
        ],
        &format!("{long_pp}\n{long_pp}\n"),
    );
    assert_eq!(code(&overlong_pp), 1);
    assert!(
        stderr(&overlong_pp).contains("exceeds 575 UTF-8 bytes"),
        "{}",
        stderr(&overlong_pp)
    );
    let jp_phrase = String::from_utf8(
        run(
            &["polyseed", "encode", "--language", "jp"],
            &format!("{typed}\n"),
        )
        .stdout,
    )
    .unwrap();
    // `polyseed encode` also accepts an unencrypted Monero phrase directly (e.g. to encrypt or switch coin/language):
    let reenc = run(
        &["polyseed", "encode", "--coin", "aeon", "--passphrase"],
        &format!("{jp_phrase}Cafe\u{301}\nCafe\u{301}\n"),
    );
    assert_eq!(code(&reenc), 0, "{}", stderr(&reenc));
    let reenc_dec = run(
        &["polyseed", "decode", "--coin", "aeon", "--passphrase"],
        &format!("{}Café\n", String::from_utf8(reenc.stdout).unwrap()),
    );
    assert_eq!(code(&reenc_dec), 0, "{}", stderr(&reenc_dec));
    assert_eq!(reenc_dec.stdout, format!("{typed}\n").as_bytes());
    // Translating Japanese -> default English works, while a no-op English Monero -> English Monero re-encode is refused:
    let jp_to_en = run(&["polyseed", "encode"], &jp_phrase);
    assert_eq!(code(&jp_to_en), 0, "{}", stderr(&jp_to_en));
    let noop = run(&["polyseed", "encode"], &plain_phrase);
    assert_eq!(code(&noop), 2);
    assert!(
        stderr(&noop).contains("already an unencrypted English Monero phrase"),
        "{}",
        stderr(&noop)
    );
    assert!(!stderr(&noop).contains("try again"), "{}", stderr(&noop));
    assert_eq!(
        code(&run(
            &["polyseed", "encode", "--birthday", "now"],
            &plain_phrase
        )),
        2
    );
    // Encrypted Monero phrase: no-op Monero English -> Monero English is refused, double-encrypt
    // is refused, while translating coin/language preserves the encrypted payload without
    // prompting for the passphrase or surfacing a Polyseed `check`:
    let encrypted_noop = run(&["polyseed", "encode"], &phrase);
    assert_eq!(code(&encrypted_noop), 2);
    assert!(
        stderr(&encrypted_noop).contains("already an encrypted English Monero phrase"),
        "{}",
        stderr(&encrypted_noop)
    );
    assert!(
        !stderr(&encrypted_noop).contains("try again"),
        "{}",
        stderr(&encrypted_noop)
    );
    let encrypted_double = run(
        &["polyseed", "encode", "--passphrase"],
        &format!("{phrase}x\nx\n"),
    );
    assert_eq!(code(&encrypted_double), 2);
    assert!(
        stderr(&encrypted_double).contains("already passphrase-encrypted; omit --passphrase"),
        "{}",
        stderr(&encrypted_double)
    );
    let enc_aeon_es = run(
        &["polyseed", "encode", "--coin", "aeon", "--language", "es"],
        &phrase,
    );
    assert_eq!(code(&enc_aeon_es), 0, "{}", stderr(&enc_aeon_es));
    assert!(
        stderr(&enc_aeon_es).contains("features 5, encrypted true\n")
            && !stderr(&enc_aeon_es).contains("check"),
        "{}",
        stderr(&enc_aeon_es)
    );
    let enc_aeon_dec = run(
        &[
            "polyseed",
            "decode",
            "--coin",
            "aeon",
            "--language",
            "es",
            "--passphrase",
            "--check",
            &poly_chk,
        ],
        &format!("{}Café\n", String::from_utf8(enc_aeon_es.stdout).unwrap()),
    );
    assert_eq!(code(&enc_aeon_dec), 0, "{}", stderr(&enc_aeon_dec));
    assert_eq!(enc_aeon_dec.stdout, format!("{typed}\n").as_bytes());

    let help = run(&["polyseed", "encode", "--help"], "");
    assert_eq!(code(&help), 0, "{}", stderr(&help));
    let help_text = String::from_utf8(help.stdout).unwrap();
    for expected in [
        "typed poly:BIRTHDAY:FEATURES:SECRET",
        "16-word Monero phrase",
        "32-byte polyseed_store",
        "bare 19-byte secret",
        "--random generates a fresh secret",
        "--dice hashes 60 or more six-sided-dice rolls",
    ] {
        assert!(
            help_text.contains(expected),
            "missing {expected:?} in:\n{help_text}"
        );
    }

    // `--format spendkey` (key mod l), `--format viewkey`, `--format address [--index X,Y]`
    let feather_phrase = "usage future win what siege time horse old visit speed toy cable topple vague convince exclude\n";
    let spend = run(
        &["polyseed", "decode", "--format", "spendkey"],
        feather_phrase,
    );
    assert_eq!(code(&spend), 0, "{}", stderr(&spend));
    assert_eq!(
        spend.stdout,
        b"5d751cf7da2dea70b98df04d89b0a595042953aa8c6f27a56320803858ef8302\n"
    );
    assert_eq!(
        code(&run(
            &["polyseed", "decode", "--format", "scalar"],
            feather_phrase
        )),
        2
    );
    let view = run(
        &["polyseed", "decode", "--format", "viewkey"],
        feather_phrase,
    );
    assert_eq!(code(&view), 0, "{}", stderr(&view));
    assert_eq!(
        view.stdout,
        b"4d69bf0a1bd08f0c5fabcc24bc0a2e9684cd4cea185a9cc2eb0d80031e45c008\n"
    );
    let addr00 = run(
        &["polyseed", "decode", "--format", "address"],
        &plain_phrase,
    );
    assert_eq!(code(&addr00), 0, "{}", stderr(&addr00));
    assert!(addr00.stdout.starts_with(b"4") && addr00.stdout.len() == 96);
    let addr01 = run(
        &[
            "polyseed", "decode", "--format", "address", "--index", "0,1",
        ],
        &plain_phrase,
    );
    assert_eq!(code(&addr01), 0, "{}", stderr(&addr01));
    assert!(addr01.stdout.starts_with(b"8") && addr01.stdout.len() == 96);
    assert_eq!(
        code(&run(
            &["polyseed", "decode", "--index", "0,1"],
            &plain_phrase
        )),
        2
    );
    assert_eq!(
        code(&run(
            &["polyseed", "decode", "--coin", "aeon", "--format", "address"],
            &plain_phrase
        )),
        2
    );
    assert_eq!(
        code(&run(
            &["polyseed", "decode", "--coin", "aeon", "--format", "viewkey"],
            &plain_phrase
        )),
        2
    );
}

/// Multi-group generation, extendable shares, and NFKD SLIP-39 passphrases.
#[test]
fn slip39_groups_and_passphrases() {
    let t = Tmp::new("slip39-options");
    let secret = "ab".repeat(32);
    // Single ligature U+FB01 ("ﬁ") NFKD-normalizes to ASCII "fi"; U+00E9 ("é")
    // NFKD-normalizes to "e" + U+0301 (non-ASCII), which SLIP-39 rejects.
    let bad_pp = run(
        &["slip39", "split", "--passphrase"],
        &format!("{secret}\nCafé\n"),
    );
    assert_eq!(code(&bad_pp), 1);
    assert!(
        stderr(&bad_pp).contains("printable ASCII"),
        "{}",
        stderr(&bad_pp)
    );
    let o = run(
        &[
            "slip39",
            "split",
            "--split",
            "2:2/3,1/2,2/5",
            "--passphrase",
            "--extendable",
        ],
        &format!("{secret}\npro\u{fb01}le\npro\u{fb01}le\n"),
    );
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let lines: Vec<String> = String::from_utf8(o.stdout.clone())
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.len(), 10);
    assert!(lines[0].starts_with("share g1 1/3: "));
    assert!(lines[3].starts_with("share g2 1/2: "));
    assert!(
        stderr(&o).contains("10 SLIP-39 shares in 3 groups (2 of 3 groups, 33 words each)"),
        "{}",
        stderr(&o)
    );
    // Group 1 contributes 2/3 and group 2 contributes 1/2. Plain ASCII
    // "profile" has the same NFKD form as "pro\u{fb01}le".
    let input = format!("{}\n{}\n{}\nprofile\n", lines[2], lines[0], lines[3]);
    let c = run(&["slip39", "combine", "--passphrase"], &input);
    assert_eq!(code(&c), 0, "{}", stderr(&c));
    assert_eq!(c.stdout, secret.as_bytes());
    let no_p = run(
        &["slip39", "combine"],
        &format!("{}\n{}\n{}\n", lines[2], lines[0], lines[3]),
    );
    assert_eq!(code(&no_p), 0);
    assert_ne!(no_p.stdout, secret.as_bytes());
    let s39_chk = sidecar::keys::check_bytes(&[0xab; 32]);
    let s39_chk_ok = run(
        &["slip39", "combine", "--passphrase", "--check", &s39_chk],
        &input,
    );
    assert_eq!(code(&s39_chk_ok), 0, "{}", stderr(&s39_chk_ok));
    assert_eq!(s39_chk_ok.stdout, secret.as_bytes());
    let s39_bad_out = t.p("bad-chk-s39.txt");
    let s39_chk_bad = run(
        &["slip39", "combine", "--check", &s39_chk, "-o", &s39_bad_out],
        &format!("{}\n{}\n{}\n", lines[2], lines[0], lines[3]),
    );
    assert_eq!(code(&s39_chk_bad), 1);
    assert!(s39_chk_bad.stdout.is_empty() && !std::path::Path::new(&s39_bad_out).exists());
    assert!(
        stderr(&s39_chk_bad).contains("check mismatch"),
        "{}",
        stderr(&s39_chk_bad)
    );
    for bad in [
        "1/3",
        "1:1/1",
        "1:2/3",
        "1:1/3",
        "2:2/3",
        "0:2/3,1/1",
        "1:2/17",
    ] {
        assert_eq!(
            code(&run(&["slip39", "split", "--split", bad], "")),
            2,
            "{bad}"
        );
    }
}

#[test]
fn slip21_sidecar_and_polyseed_derivation() {
    let t = Tmp::new("slip21");
    let seed_hex = "000102030405060708090a0b0c0d0e0f";
    let seed_bytes = sidecar::keys::import_bytes(seed_hex).unwrap();

    // Official SLIP-0021 vector via CLI:
    let enc_key = run(
        &["slip21", "--path", "m/SLIP-0021/Master encryption key"],
        &format!("{seed_hex}\n"),
    );
    assert_eq!(code(&enc_key), 0, "{}", stderr(&enc_key));
    let want_enc_hex = "6e7738df0e1fa4ab22a5f54173cb20b0669b46c6d37dca2f53250fcfdafec57c";
    assert_eq!(enc_key.stdout, format!("{want_enc_hex}\n").as_bytes());
    let want_enc_bytes = sidecar::keys::import_bytes(want_enc_hex).unwrap();
    let want_chk = sidecar::keys::check_bytes(&want_enc_bytes);
    assert!(
        stderr(&enc_key).contains(&format!(
            "derived 32 bytes (256 bits) via SLIP-0021 at m/SLIP-0021/Master encryption key, check {want_chk}"
        )),
        "{}",
        stderr(&enc_key)
    );

    // `--bytes`, `--b64`, `--binary -o`, `--in` and `--raw`:
    let b19 = run(
        &["slip21", "--path", "m/polyseed/0", "--bytes", "19", "--b64"],
        &format!("{seed_hex}\n"),
    );
    assert_eq!(code(&b19), 0, "{}", stderr(&b19));
    let full_p0 = sidecar::slip21::derive(
        &seed_bytes,
        &sidecar::slip21::Path::parse("m/polyseed/0").unwrap(),
    )
    .unwrap();
    let want_b19 =
        String::from_utf8(sidecar::keys::base64url_encode(&full_p0[..19]).to_vec()).unwrap();
    assert_eq!(b19.stdout, format!("{want_b19}\n").as_bytes());

    let raw_seed_file = t.p("master.bin");
    std::fs::write(&raw_seed_file, [0x42u8; 128]).unwrap();
    let bin_out = t.p("derived.bin");
    let d128 = run(
        &[
            "slip21",
            "--path",
            r"m/team\/ops/key\\0",
            "--in",
            &raw_seed_file,
            "--raw",
            "--binary",
            "-o",
            &bin_out,
        ],
        "",
    );
    assert_eq!(code(&d128), 0, "{}", stderr(&d128));
    let want_128 = sidecar::slip21::derive(
        &[0x42u8; 128],
        &sidecar::slip21::Path::parse(r"m/team\/ops/key\\0").unwrap(),
    )
    .unwrap();
    assert_eq!(std::fs::read(&bin_out).unwrap(), &want_128[..]);

    // Accepts symmetric/seed typed keys (e.g. `blake2b:` from shroud), refuses `poly:` / `totp:` and 32 B `polyseed_store`:
    let blake_b64 =
        String::from_utf8(sidecar::keys::base64url_encode(&seed_bytes).to_vec()).unwrap();
    let from_typed = run(
        &["slip21", "--path", "m/SLIP-0021/Master encryption key"],
        &format!("MASTER=blake2b:{blake_b64}\n"),
    );
    assert_eq!(code(&from_typed), 0, "{}", stderr(&from_typed));
    assert_eq!(from_typed.stdout, format!("{want_enc_hex}\n").as_bytes());

    let poly_leaf = sidecar::polyseed::Polyseed::new(&[5u8; 19], 213, 0).unwrap();
    let poly_typed = String::from_utf8(
        sidecar::keys::encode(&sidecar::keys::Typed {
            noexport: false,
            key: sidecar::keys::Key::Poly(poly_leaf),
        })
        .to_vec(),
    )
    .unwrap();
    let reject_poly_typed = run(&["slip21", "--path", "m/0"], &format!("{poly_typed}\n"));
    assert_eq!(code(&reject_poly_typed), 1);
    assert!(
        stderr(&reject_poly_typed).contains("leaf secret, not a SLIP-0021 master seed"),
        "{}",
        stderr(&reject_poly_typed)
    );
    let reject_totp_typed = run(
        &["slip21", "--path", "m/0"],
        "totp:sha1:6:30:JBSWY3DPEHPK3PXP\n",
    );
    assert_eq!(code(&reject_totp_typed), 1);

    let poly_store = sidecar::polyseed::Polyseed::new(&[5u8; 19], 213, 0)
        .unwrap()
        .to_storage();
    let poly_store_hex: String = poly_store.iter().map(|b| format!("{b:02x}")).collect();
    for cmd in [
        run(&["slip21", "--path", "m/0"], &format!("{poly_store_hex}\n")),
        run(
            &[
                "polyseed",
                "encode",
                "--slip21",
                "m/0",
                "--birthday",
                "2026-02",
            ],
            &format!("{poly_store_hex}\n"),
        ),
    ] {
        assert_eq!(code(&cmd), 1);
        assert!(
            stderr(&cmd).contains("Polyseed storage record, not a SLIP-0021 master seed"),
            "{}",
            stderr(&cmd)
        );
    }

    // Invalid paths, lengths, and flags fail cleanly:
    for bad_path in [
        "", "m", ".", "m/", "./", "laptop", "0/1", "/m/0", "//m/0", "/0", "m//0", "m//m", "m//m/",
        "m//m/0", ".//0", ".//m/0", "m/0//1", "m/0//m", "m/0//m/", "m/0//m//1", "m/0//m//m/1",
        "m/0///m/1", "m/0//ma/1", "m/0/", "./0/", r"m/a\nb", r"m/a\", r"m/0/\m/1", "m/poly",
        "m/poly/61", "m/0/poly/61/0/extra", "m/0/poly/1024/0", "m/0/poly/61/8", "m/0/poly/061/0",
        "m/0/poly/2026-12/0",
    ] {
        assert_eq!(
            code(&run(&["slip21", "--path", bad_path], "")),
            2,
            "{bad_path}"
        );
    }
    for bad_poly_flag in [
        &["slip21", "--path", "m/0/poly/51/0", "--delegate"][..],
        &["slip21", "--path", "m/0/poly/51/0", "--bytes", "19"][..],
        &["slip21", "--path", "m/0/poly/51/0", "--b64"][..],
        &["slip21", "--path", "m/0/poly/51/0", "--binary", "-o", &t.p("x.bin")][..],
    ] {
        assert_eq!(code(&run(bad_poly_flag, "")), 2, "{bad_poly_flag:?}");
    }
    assert_eq!(
        code(&run(
            &["slip21", "--path", "m/0", "--delegate", "--bytes", "19"],
            ""
        )),
        2
    );
    for bad_bytes in ["0", "15", "33", "016"] {
        assert_eq!(
            code(&run(&["slip21", "--path", "m/0", "--bytes", bad_bytes], "")),
            2,
            "{bad_bytes}"
        );
    }
    assert_eq!(
        code(&run(&["slip21", "--path", "m/0"], &"00".repeat(15))),
        1
    );
    assert_eq!(
        code(&run(&["slip21", "--path", "m/0"], &"00".repeat(129))),
        1
    );
    // Relative path (`./...`) requires an exact 32-byte chaining key (and still rejects 32 B `polyseed_store`):
    assert_eq!(
        code(&run(
            &["slip21", "--path", "./laptop"],
            &format!("{seed_hex}\n")
        )),
        1
    );
    assert_eq!(
        code(&run(&["slip21", "--path", "./laptop"], &"00".repeat(64))),
        1
    );
    assert_eq!(
        code(&run(
            &["slip21", "--path", "./laptop"],
            &format!("{poly_store_hex}\n")
        )),
        1
    );

    // Subtree delegation (`--delegate` + `./...` relative path):
    // `m/ssh` (--delegate) -> `./laptop` equals `m/ssh/laptop` bit-for-bit!
    let toy_seed = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
    let direct_laptop = run(
        &["slip21", "--path", "m/ssh/laptop"],
        &format!("{toy_seed}\n"),
    );
    assert_eq!(code(&direct_laptop), 0, "{}", stderr(&direct_laptop));
    assert_eq!(
        direct_laptop.stdout,
        b"adc5f00e55db5a8262158ba6cc5a90497ed42a1b9249c0f01a7ca22308fabab5\n"
    );
    let ssh_delegate = run(
        &["slip21", "--path", "m/ssh", "--delegate"],
        &format!("{toy_seed}\n"),
    );
    assert_eq!(code(&ssh_delegate), 0, "{}", stderr(&ssh_delegate));
    assert!(
        stderr(&ssh_delegate)
            .contains("derived 32-byte (256 bits) SLIP-0021 chaining key at m/ssh"),
        "{}",
        stderr(&ssh_delegate)
    );
    let delegated_laptop = run(
        &["slip21", "--path", "./laptop"],
        &String::from_utf8_lossy(&ssh_delegate.stdout),
    );
    assert_eq!(code(&delegated_laptop), 0, "{}", stderr(&delegated_laptop));
    assert_eq!(delegated_laptop.stdout, direct_laptop.stdout);

    // Delegated chaining key also works directly with `polyseed encode --slip21 ./<rel_path>`:
    let direct_poly = run(
        &[
            "polyseed",
            "encode",
            "--slip21",
            "m/ssh/wallet0",
            "--birthday",
            "2026-02",
        ],
        &format!("{toy_seed}\n"),
    );
    assert_eq!(code(&direct_poly), 0, "{}", stderr(&direct_poly));
    let delegated_poly = run(
        &[
            "polyseed",
            "encode",
            "--slip21",
            "./wallet0",
            "--birthday",
            "2026-02",
        ],
        &String::from_utf8_lossy(&ssh_delegate.stdout),
    );
    assert_eq!(code(&delegated_poly), 0, "{}", stderr(&delegated_poly));
    assert_eq!(delegated_poly.stdout, direct_poly.stdout);

    // Nested master re-root (`//m/`): `m/ssh//m/ops/laptop` equals `m/ssh` (I_R) -> `m/ops/laptop`,
    // and works for `polyseed encode --slip21` as well:
    let ssh_leaf = run(&["slip21", "--path", "m/ssh"], &format!("{toy_seed}\n"));
    assert_eq!(code(&ssh_leaf), 0, "{}", stderr(&ssh_leaf));
    let piped_reseed = run(
        &["slip21", "--path", "m/ops/laptop"],
        &String::from_utf8_lossy(&ssh_leaf.stdout),
    );
    assert_eq!(code(&piped_reseed), 0, "{}", stderr(&piped_reseed));
    let inline_reseed = run(
        &["slip21", "--path", "m/ssh//m/ops/laptop"],
        &format!("{toy_seed}\n"),
    );
    assert_eq!(code(&inline_reseed), 0, "{}", stderr(&inline_reseed));
    assert_eq!(inline_reseed.stdout, piped_reseed.stdout);
    assert!(
        stderr(&inline_reseed).contains("at m/ssh//m/ops/laptop"),
        "{}",
        stderr(&inline_reseed)
    );
    let piped_reseed_poly = run(
        &[
            "polyseed",
            "encode",
            "--slip21",
            "m/ops/wallet0",
            "--birthday",
            "2026-02",
        ],
        &String::from_utf8_lossy(&ssh_leaf.stdout),
    );
    assert_eq!(code(&piped_reseed_poly), 0, "{}", stderr(&piped_reseed_poly));
    let inline_reseed_poly = run(
        &[
            "polyseed",
            "encode",
            "--slip21",
            "m/ssh//m/ops/wallet0",
            "--birthday",
            "2026-02",
        ],
        &format!("{toy_seed}\n"),
    );
    assert_eq!(
        code(&inline_reseed_poly),
        0,
        "{}",
        stderr(&inline_reseed_poly)
    );
    assert_eq!(inline_reseed_poly.stdout, piped_reseed_poly.stdout);

    // End-to-end SLIP-39 -> `polyseed encode --slip21` -> `polyseed decode`:
    let s39 = run(
        &["slip39", "split", "--split", "2/3"],
        &format!("{seed_hex}\n"),
    );
    assert_eq!(code(&s39), 0, "{}", stderr(&s39));
    let two_shares: String = String::from_utf8(s39.stdout)
        .unwrap()
        .lines()
        .take(2)
        .map(|l| format!("{l}\n"))
        .collect();
    let recovered = run(&["slip39", "combine"], &two_shares);
    assert_eq!(code(&recovered), 0, "{}", stderr(&recovered));

    // `--slip21` prefix requires `--birthday`, full `.../poly/<B>/<F>` path forbids overrides,
    // and `--slip21` conflicts with `--random`/`--dice`:
    assert_eq!(
        code(&run(
            &["polyseed", "encode", "--slip21", "m/polyseed/0"],
            &String::from_utf8_lossy(&recovered.stdout),
        )),
        2
    );
    assert_eq!(
        code(&run(
            &[
                "polyseed",
                "encode",
                "--slip21",
                "m/polyseed/0/poly/51/0",
                "--birthday",
                "2026-02",
            ],
            &String::from_utf8_lossy(&recovered.stdout),
        )),
        2
    );
    assert_eq!(
        code(&run(
            &[
                "polyseed",
                "encode",
                "--slip21",
                "m/polyseed/0/poly/51/0",
                "--features",
                "0",
            ],
            &String::from_utf8_lossy(&recovered.stdout),
        )),
        2
    );
    assert_eq!(
        code(&run(
            &[
                "polyseed",
                "encode",
                "--slip21",
                "m/polyseed/0",
                "--random",
                "--birthday",
                "now",
            ],
            "",
        )),
        2
    );
    assert_eq!(
        code(&run(
            &[
                "polyseed",
                "encode",
                "--slip21",
                "m/polyseed/0",
                "--dice",
                "--birthday",
                "now",
            ],
            "",
        )),
        2
    );

    // Pick a prefix whose expanded `<PREFIX>/poly/51/3` node has nonzero top two bits on byte 18
    // to prove `--slip21` canonicalizes cleanly without printing the bare-secret warning, and
    // verify all 3 equivalent derivations match:
    //   1. `polyseed encode --slip21 <PREFIX> --birthday 2026-02 --features 3`
    //   2. `polyseed encode --slip21 <PREFIX>/poly/51/3` (no `--birthday` / `--features`!)
    //   3. `slip21 --path <PREFIX>/poly/51/3 | polyseed encode`
    let mut noncanon_path = None;
    for i in 0..32 {
        let pref = format!("m/polyseed/{i}");
        let full = format!("{pref}/poly/51/3");
        let k = sidecar::slip21::derive(&seed_bytes, &sidecar::slip21::Path::parse(&full).unwrap())
            .unwrap();
        if k[18] & 0xc0 != 0 {
            noncanon_path = Some((pref, full, k));
            break;
        }
    }
    let (chosen_path, chosen_full_path, chosen_key) =
        noncanon_path.expect("found path with top bits set");
    let poly_from_s21 = run(
        &[
            "polyseed",
            "encode",
            "--slip21",
            &chosen_path,
            "--birthday",
            "2026-02",
            "--features",
            "3",
        ],
        &String::from_utf8_lossy(&recovered.stdout),
    );
    assert_eq!(code(&poly_from_s21), 0, "{}", stderr(&poly_from_s21));
    assert!(
        !stderr(&poly_from_s21).contains("cleared the top two bits"),
        "{}",
        stderr(&poly_from_s21)
    );
    let mut want_secret = [0u8; 19];
    want_secret.copy_from_slice(&chosen_key[..19]);
    want_secret[18] &= 0x3f;
    let want_poly_chk = sidecar::keys::check_bytes(&want_secret);
    assert!(
        stderr(&poly_from_s21).contains(&format!(
            "derived Polyseed at {chosen_full_path}, coin monero, language English, birthday index:51 / 2026-02 (starts 2026-01-31 18:44 UTC), features 3, encrypted false, check {want_poly_chk}"
        )),
        "{}",
        stderr(&poly_from_s21)
    );
    let poly_from_full = run(
        &["polyseed", "encode", "--slip21", &chosen_full_path],
        &String::from_utf8_lossy(&recovered.stdout),
    );
    assert_eq!(code(&poly_from_full), 0, "{}", stderr(&poly_from_full));
    assert_eq!(poly_from_full.stdout, poly_from_s21.stdout);

    // Bare-root (`m`, `.`) and trailing `//m` prefixes expand consistently with `slip21 --path`:
    for (prefix, expanded) in [
        ("m", "m/poly/61/0"),
        ("m/xmr/0//m", "m/xmr/0//m/poly/61/0"),
    ] {
        let via_prefix = run(
            &[
                "polyseed",
                "encode",
                "--slip21",
                prefix,
                "--birthday",
                "index:61",
            ],
            &format!("{seed_hex}\n"),
        );
        assert_eq!(code(&via_prefix), 0, "{prefix}: {}", stderr(&via_prefix));
        assert!(
            stderr(&via_prefix).contains(&format!("derived Polyseed at {expanded},")),
            "{}",
            stderr(&via_prefix)
        );
        let via_full = run(
            &["polyseed", "encode", "--slip21", expanded],
            &format!("{seed_hex}\n"),
        );
        assert_eq!(code(&via_full), 0, "{}", stderr(&via_full));
        assert_eq!(via_prefix.stdout, via_full.stdout);
        let via_s21 = run(&["slip21", "--path", expanded], &format!("{seed_hex}\n"));
        assert_eq!(code(&via_s21), 0, "{}", stderr(&via_s21));
        let via_s21_encode = run(
            &["polyseed", "encode"],
            &String::from_utf8_lossy(&via_s21.stdout),
        );
        assert_eq!(code(&via_s21_encode), 0, "{}", stderr(&via_s21_encode));
        assert_eq!(via_s21_encode.stdout, via_full.stdout);
    }
    let rel_root_prefix = run(
        &[
            "polyseed",
            "encode",
            "--slip21",
            ".",
            "--birthday",
            "index:61",
        ],
        &String::from_utf8_lossy(&ssh_delegate.stdout),
    );
    assert_eq!(
        code(&rel_root_prefix),
        0,
        "{}",
        stderr(&rel_root_prefix)
    );
    let rel_root_s21 = run(
        &["slip21", "--path", "./poly/61/0"],
        &String::from_utf8_lossy(&ssh_delegate.stdout),
    );
    assert_eq!(code(&rel_root_s21), 0, "{}", stderr(&rel_root_s21));
    let rel_root_s21_encode = run(
        &["polyseed", "encode"],
        &String::from_utf8_lossy(&rel_root_s21.stdout),
    );
    assert_eq!(
        code(&rel_root_s21_encode),
        0,
        "{}",
        stderr(&rel_root_s21_encode)
    );
    assert_eq!(rel_root_prefix.stdout, rel_root_s21_encode.stdout);
    assert_eq!(
        code(&run(
            &[
                "polyseed",
                "encode",
                "--slip21",
                "m/xmr/0//m",
            ],
            &format!("{seed_hex}\n"),
        )),
        2
    );

    let s21_typed_poly = run(
        &["slip21", "--path", &chosen_full_path],
        &String::from_utf8_lossy(&recovered.stdout),
    );
    assert_eq!(code(&s21_typed_poly), 0, "{}", stderr(&s21_typed_poly));
    assert!(
        s21_typed_poly.stdout.starts_with(b"poly:51:3:"),
        "{:?}",
        String::from_utf8_lossy(&s21_typed_poly.stdout)
    );
    assert!(
        stderr(&s21_typed_poly).contains(&format!(
            "derived Polyseed record via SLIP-0021 at {chosen_full_path}, birthday index:51 / 2026-02 (starts 2026-01-31 18:44 UTC), features 3, check {want_poly_chk}"
        )),
        "{}",
        stderr(&s21_typed_poly)
    );
    let poly_from_pipe = run(
        &["polyseed", "encode"],
        &String::from_utf8_lossy(&s21_typed_poly.stdout),
    );
    assert_eq!(code(&poly_from_pipe), 0, "{}", stderr(&poly_from_pipe));
    assert_eq!(poly_from_pipe.stdout, poly_from_s21.stdout);

    // Past birthday (`2021-11`) emits no future-birthday warning, whereas a far-future month (`2107-02`) warns
    // (both via `--slip21 <PREFIX> --birthday 2107-02` and via full `--slip21 <PREFIX>/poly/1023/0`):
    let past_s21 = run(
        &[
            "polyseed",
            "encode",
            "--slip21",
            &chosen_path,
            "--birthday",
            "2021-11",
        ],
        &String::from_utf8_lossy(&recovered.stdout),
    );
    assert_eq!(code(&past_s21), 0, "{}", stderr(&past_s21));
    assert!(
        !stderr(&past_s21).contains("warning"),
        "{}",
        stderr(&past_s21)
    );
    let future_s21 = run(
        &[
            "polyseed",
            "encode",
            "--slip21",
            &chosen_path,
            "--birthday",
            "2107-02",
        ],
        &String::from_utf8_lossy(&recovered.stdout),
    );
    assert_eq!(code(&future_s21), 0, "{}", stderr(&future_s21));
    assert!(
        stderr(&future_s21).ends_with(
            "warning: birthday index:1023 starts at 2107-02-01 10:09 UTC (in the future); do not fund this wallet before then, or use --birthday now\n"
        ),
        "{}",
        stderr(&future_s21)
    );
    let future_full_s21 = run(
        &[
            "polyseed",
            "encode",
            "--slip21",
            &format!("{chosen_path}/poly/1023/0"),
        ],
        &String::from_utf8_lossy(&recovered.stdout),
    );
    assert_eq!(code(&future_full_s21), 0, "{}", stderr(&future_full_s21));
    assert_eq!(future_full_s21.stdout, future_s21.stdout);
    assert!(
        stderr(&future_full_s21).ends_with(
            "warning: birthday index:1023 starts at 2107-02-01 10:09 UTC (in the future); do not fund this wallet before then, or use --birthday now\n"
        ),
        "{}",
        stderr(&future_full_s21)
    );
    let dec = run(
        &[
            "polyseed",
            "decode",
            "--format",
            "hex",
            "--check",
            &want_poly_chk,
        ],
        &String::from_utf8(poly_from_s21.stdout).unwrap(),
    );
    assert_eq!(code(&dec), 0, "{}", stderr(&dec));
    let want_secret_hex: String = want_secret.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(dec.stdout, format!("{want_secret_hex}\n").as_bytes());
}
