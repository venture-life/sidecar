//! Differential Polyseed test against the adjacent C reference checkout.
//! Skipped when ../polyseed or gcc is unavailable.

use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn c_reference_random_vectors_all_languages_and_coins() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let reference = root.join("polyseed");
    if !reference.exists()
        || !std::path::Path::new("/usr/include/openssl/evp.h").exists()
        || Command::new("gcc").arg("--version").output().is_err()
    {
        eprintln!("skipped: adjacent Polyseed C reference or gcc unavailable");
        return;
    }
    let dir = std::env::temp_dir().join(format!("sidecar-polyseed-ref-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let source = dir.join("ref.c");
    let mut f = std::fs::File::create(&source).unwrap();
    f.write_all(br#"
#include <polyseed.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
static void pbkdf2(const uint8_t* pw, size_t pwlen, const uint8_t* salt, size_t saltlen,
    uint64_t iterations, uint8_t* key, size_t keylen) {
    if (!PKCS5_PBKDF2_HMAC((const char*)pw, pwlen, salt, saltlen,
        iterations, EVP_sha256(), keylen, key)) abort();
}
static uint8_t entropy[19];
static uint64_t birthday_time;
static void randbytes(void* out, size_t n) { memcpy(out, entropy, n); }
static void memzero(void* p, size_t n) { volatile uint8_t* v = p; while (n--) *v++ = 0; }
static size_t norm_noop(const char* s, polyseed_str out) {
    size_t n = strlen(s); memcpy(out, s, n + 1); return n;
}
static size_t nfkd_spaces(const char* s, polyseed_str out) {
    size_t j = 0;
    while (*s && j + 1 < POLYSEED_STR_SIZE) {
        if ((unsigned char)s[0] == 0xe3 && (unsigned char)s[1] == 0x80 && (unsigned char)s[2] == 0x80) {
            out[j++] = ' '; s += 3;
        } else {
            out[j++] = *s++;
        }
    }
    out[j] = 0;
    return j;
}
static uint64_t now(void) { return birthday_time; }
int main(int argc, char** argv) {
    if (argc != 6 && argc != 7) return 2;
    for (int i = 0; i < 19; ++i) {
        unsigned x; if (sscanf(argv[1] + 2*i, "%2x", &x) != 1) return 2;
        entropy[i] = x;
    }
    birthday_time = 1635768000ULL + strtoull(argv[2], 0, 10) * 2629746ULL;
    unsigned features = strtoul(argv[3], 0, 10);
    int lang_idx = atoi(argv[4]);
    polyseed_coin coin = (polyseed_coin)strtoul(argv[5], 0, 10);
    polyseed_dependency d = { randbytes, pbkdf2, memzero, norm_noop, nfkd_spaces, now, 0, 0 };
    polyseed_inject(&d);
    polyseed_enable_features(7);
    polyseed_data* p;
    if (polyseed_create(features, &p)) return 3;
    polyseed_storage store;
    polyseed_store(p, store);
    uint8_t key[32];
    polyseed_keygen(p, coin, sizeof(key), key);
    if (argc == 7) polyseed_crypt(p, argv[6]);
    polyseed_str phrase;
    polyseed_encode(p, polyseed_get_lang(lang_idx), coin, phrase);
    puts(phrase);
    for (size_t i = 0; i < sizeof(key); ++i) printf("%02x", key[i]);
    putchar('\n');
    for (size_t i = 0; i < sizeof(store); ++i) printf("%02x", store[i]);
    putchar('\n');
    /* Also verify C can decode what it encoded */
    const polyseed_lang* det = 0;
    polyseed_data* q = 0;
    if (polyseed_decode(phrase, coin, &det, &q) != POLYSEED_OK) return 4;
    polyseed_free(q);
    polyseed_free(p);
    return 0;
}
"#).unwrap();
    drop(f);
    let exe = dir.join("ref");
    let mut c = Command::new("gcc");
    c.arg("-std=c11")
        .arg("-DPOLYSEED_STATIC")
        .arg("-I")
        .arg(reference.join("include"));
    c.arg(&source);
    for entry in std::fs::read_dir(reference.join("src")).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().is_some_and(|e| e == "c") {
            c.arg(p);
        }
    }
    let out = c.arg("-o").arg(&exe).arg("-lcrypto").output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let coins = [0u16, 1, 2, 3, 42, 2047];
    let mut x = 0x9e3779b97f4a7c15u64;
    for case in 0..30u16 {
        let mut secret = [0u8; 19];
        for b in &mut secret {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        secret[18] &= 0x3f;
        let birthday = (case * 35) % 1024;
        let features = (case % 8) as u8;
        let lang_idx = usize::from(case % 10);
        let lang = sidecar::polyseed::Language::ALL[lang_idx];
        let coin = sidecar::polyseed::Coin(coins[usize::from(case) % coins.len()]);
        // Pass pure NFKD ASCII passphrase to C (`norm_noop`), and test NFKD equivalence on the Rust side:
        let pass = if case % 2 == 0 {
            Some("password")
        } else {
            None
        };
        let p = sidecar::polyseed::Polyseed::new(&secret, birthday, features).unwrap();
        let got = p.encode(coin, lang, pass.map(str::as_bytes));
        let got_key: String = p.keygen(coin).iter().map(|b| format!("{b:02x}")).collect();
        let got_store: String = p.to_storage().iter().map(|b| format!("{b:02x}")).collect();
        let hex = secret
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let mut cmd = Command::new(&exe);
        cmd.arg(hex)
            .arg(birthday.to_string())
            .arg(features.to_string())
            .arg(lang_idx.to_string())
            .arg(coin.0.to_string());
        if let Some(p) = pass {
            cmd.arg(p);
        }
        let out = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "case {case} ({}): status {:?}, {}",
            lang.name,
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut lines = stdout.lines();
        // C uses `norm_noop` (so C outputs NFKD); NFC-normalizing C's phrase matches Rust's composed output:
        let c_phrase_raw = lines.next().unwrap_or_default().trim();
        let want_phrase = sidecar::nfc(c_phrase_raw);
        assert_eq!(
            got.trim(),
            want_phrase.trim(),
            "case {case} ({}) phrase",
            lang.name
        );
        assert_eq!(
            got_key,
            lines.next().unwrap_or_default().trim(),
            "case {case} ({}) keygen",
            lang.name
        );
        assert_eq!(
            got_store,
            lines.next().unwrap_or_default().trim(),
            "case {case} ({}) storage",
            lang.name
        );
        // Rust also decodes both the NFC phrase and C's raw NFKD phrase back to the exact seed:
        let (dec_nfc, _, _) =
            sidecar::polyseed::Polyseed::decode(&got, coin, Some(lang), pass.map(str::as_bytes))
                .unwrap();
        let (dec_nfkd, _, _) = sidecar::polyseed::Polyseed::decode(
            c_phrase_raw,
            coin,
            Some(lang),
            pass.map(str::as_bytes),
        )
        .unwrap();
        assert_eq!(dec_nfc.secret(), &secret);
        assert_eq!(dec_nfkd.secret(), &secret);
        assert_eq!((dec_nfc.birthday, dec_nfc.features), (birthday, features));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn c_monero_reference_subaddresses_and_scalars() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .to_path_buf();
    let monero = root.parent().unwrap().join("monero/src");
    if !monero.join("crypto/crypto-ops.c").exists()
        || Command::new("gcc").arg("--version").output().is_err()
    {
        eprintln!("skipped: ../../monero/src or gcc unavailable");
        return;
    }
    let dir = std::env::temp_dir().join(format!("sidecar-monero-ref-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sodium")).unwrap();
    std::fs::write(
        dir.join("sodium/crypto_verify_32.h"),
        b"static inline int crypto_verify_32(const unsigned char* x, const unsigned char* y) {\
          unsigned int d = 0; for (int i = 0; i < 32; ++i) d |= x[i] ^ y[i]; return (1 & ((d - 1) >> 8)) - 1; }\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("warnings.h"),
        b"#define DISABLE_VS_WARNINGS(x)\n#define PUSH_WARNINGS\n#define POP_WARNINGS\n#define DISABLE_GCC_AND_CLANG_WARNING(x)\n",
    )
    .unwrap();
    let epee_inc = root.parent().unwrap().join("monero/contrib/epee/include");
    let source = dir.join("xmr_ref.c");
    let mut f = std::fs::File::create(&source).unwrap();
    f.write_all(br#"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "crypto/crypto-ops.h"
#include "crypto/keccak.h"

static const char ALPHA[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
static const size_t ENC_SIZES[] = {0, 2, 3, 5, 6, 7, 9, 10, 11};

static void encode_block(const uint8_t* block, size_t size, char* res) {
    uint64_t num = 0;
    for (size_t i = 0; i < size; ++i) num = (num << 8) | block[i];
    size_t out_len = ENC_SIZES[size];
    for (size_t i = 0; i < out_len; ++i) res[i] = '1';
    int idx = (int)out_len - 1;
    while (num > 0) {
        res[idx--] = ALPHA[num % 58];
        num /= 58;
    }
}

static void base58_addr(uint8_t tag, const uint8_t D[32], const uint8_t C[32], char out[96]) {
    uint8_t buf[69];
    buf[0] = tag;
    memcpy(buf + 1, D, 32);
    memcpy(buf + 33, C, 32);
    uint8_t h[32];
    keccak(buf, 65, h, 32);
    memcpy(buf + 65, h, 4);
    for (int i = 0; i < 8; ++i) encode_block(buf + i * 8, 8, out + i * 11);
    encode_block(buf + 64, 5, out + 88);
    out[95] = 0;
}

int main(int argc, char** argv) {
    if (argc != 4) return 2;
    uint8_t seed[32];
    for (int i = 0; i < 32; ++i) { unsigned x; if (sscanf(argv[1] + 2*i, "%2x", &x) != 1) return 2; seed[i] = x; }
    uint32_t major = (uint32_t)strtoul(argv[2], 0, 10);
    uint32_t minor = (uint32_t)strtoul(argv[3], 0, 10);

    uint8_t b[32], a[32], B[32], A[32];
    memcpy(b, seed, 32);
    sc_reduce32(b);
    ge_p3 pB, pA;
    ge_scalarmult_base(&pB, b);
    ge_p3_tobytes(B, &pB);

    keccak(b, 32, a, 32);
    sc_reduce32(a);
    ge_scalarmult_base(&pA, a);
    ge_p3_tobytes(A, &pA);

    for (int i = 0; i < 32; ++i) printf("%02x", b[i]);
    putchar('\n');
    for (int i = 0; i < 32; ++i) printf("%02x", a[i]);
    putchar('\n');

    char addr[96];
    if (major == 0 && minor == 0) {
        base58_addr(18, B, A, addr);
    } else {
        uint8_t sub_in[8 + 32 + 8];
        memcpy(sub_in, "SubAddr\0", 8);
        memcpy(sub_in + 8, a, 32);
        sub_in[40] = major & 0xff; sub_in[41] = (major >> 8) & 0xff; sub_in[42] = (major >> 16) & 0xff; sub_in[43] = (major >> 24) & 0xff;
        sub_in[44] = minor & 0xff; sub_in[45] = (minor >> 8) & 0xff; sub_in[46] = (minor >> 16) & 0xff; sub_in[47] = (minor >> 24) & 0xff;
        uint8_t m[32], D[32], C[32];
        keccak(sub_in, sizeof(sub_in), m, 32);
        sc_reduce32(m);
        ge_p3 pM, pD;
        ge_scalarmult_base(&pM, m);
        ge_cached cB;
        ge_p3_to_cached(&cB, &pB);
        ge_p1p1 p1;
        ge_add(&p1, &pM, &cB);
        ge_p1p1_to_p3(&pD, &p1);
        ge_p3_tobytes(D, &pD);
        ge_p2 pC2;
        ge_scalarmult(&pC2, a, &pD);
        ge_tobytes(C, &pC2);
        base58_addr(42, D, C, addr);
    }
    puts(addr);
    return 0;
}
"#).unwrap();
    drop(f);
    let exe = dir.join("xmr_ref");
    let out = Command::new("gcc")
        .arg("-std=gnu11")
        .arg("-I")
        .arg(&dir)
        .arg("-I")
        .arg(&monero)
        .arg("-I")
        .arg(monero.join("common"))
        .arg("-I")
        .arg(&epee_inc)
        .arg(&source)
        .arg(monero.join("crypto/crypto-ops.c"))
        .arg(monero.join("crypto/crypto-ops-data.c"))
        .arg(monero.join("crypto/keccak.c"))
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let indices = [(0u32, 0u32), (0, 1), (0, 2), (1, 0), (1, 5), (50, 199)];
    let mut x = 0x123456789abcdef0u64;
    for case in 0..12usize {
        let mut secret = [0u8; 19];
        for b in &mut secret {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        secret[18] &= 0x3f;
        let p = sidecar::polyseed::Polyseed::new(&secret, (case as u16) * 41, (case % 8) as u8)
            .unwrap();
        let seed_hex: String = p
            .keygen(sidecar::polyseed::Coin::MONERO)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let got_scalar: String = p
            .keygen_scalar(sidecar::polyseed::Coin::MONERO)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let got_view: String = p
            .monero_view_key()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let (major, minor) = indices[case % indices.len()];
        let got_addr = p.monero_address(major, minor);

        let out = Command::new(&exe)
            .args([&seed_hex, &major.to_string(), &minor.to_string()])
            .output()
            .unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut lines = stdout.lines();
        assert_eq!(
            got_scalar,
            lines.next().unwrap_or_default().trim(),
            "case {case} scalar"
        );
        assert_eq!(
            got_view,
            lines.next().unwrap_or_default().trim(),
            "case {case} view key"
        );
        assert_eq!(
            got_addr,
            lines.next().unwrap_or_default().trim(),
            "case {case} ({major},{minor}) address"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
