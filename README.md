# sidecar

`sidecar` provides three standalone paper-backup and key-derivation CLI primitives designed to sit alongside wallets and other secret-management tools:

```text
sidecar slip39   split|combine
sidecar slip21   --path m/...
sidecar polyseed encode|decode
```

It implements SLIP-39, SLIP-0021, and Polyseed directly in Rust and includes compatibility and differential reference tests. Detailed workflows and standalone recovery instructions are in [USAGE.md](USAGE.md).

## Build

```sh
cargo build --release
./target/release/sidecar --help
```

## Polyseed

Encode bare entropy, typed `poly` records, official `polyseed_store` data, or a Monero phrase:

```sh
sidecar polyseed encode
sidecar polyseed encode --random --passphrase
sidecar polyseed encode --dice --birthday 2026-02
sidecar polyseed encode --slip21 m/0 --birthday 2026-02
sidecar polyseed encode --slip21 m/0/poly/51/0
sidecar polyseed encode --in secret.bin --raw --birthday index:213 --features 0
sidecar polyseed encode --coin wownero --language pt
```

Typed `poly` records, `polyseed_store` payloads, Monero phrases, and full `--slip21 .../poly/<birthday>/<features>` paths carry their own birthday and features; when passphrase-encrypted, `polyseed encode` (without `--passphrase`) preserves the encrypted payload directly across formats, languages, or coins. Bare 19-byte secrets and `--slip21 <PREFIX>` derivations require an explicit `--birthday` (such as `--birthday now` or `--birthday YYYY-MM`, expanding `<PREFIX>` to `<PREFIX>/poly/<birthday>/<features>`), and noncanonical bare 19-byte inputs have the top two bits of byte 18 cleared with a warning. Dice derivation (`--dice`) hashes `>= 60` rolls via `SHA-256("sidecar-polyseed-dice-v1\0" || canonical_roll_digits)` (see [USAGE.md](USAGE.md)).

Decode a 16-word phrase:

```sh
sidecar polyseed decode
sidecar polyseed decode --passphrase --check a1b2
sidecar polyseed decode --format key
sidecar polyseed decode --format spendkey
sidecar polyseed decode --format viewkey
sidecar polyseed decode --format address --index 0,1
sidecar polyseed decode --format storage
sidecar polyseed decode --format binary -o secret.bin
sidecar polyseed decode --no-decrypt --format storage
```

All ten Polyseed languages and named/numeric coin flags are supported. Output formats are `poly`, `key`, `spendkey`, `viewkey`, `address`, `storage`, `storage-binary`, `hex`, `b64`, and `binary`. For a passphrase-protected phrase, `--no-decrypt` preserves the encrypted payload in self-describing formats (`poly`, `storage`, or `storage-binary`, without surfacing a seed check) so it can be split with `slip39` or re-encoded with `polyseed encode`; derived keys/addresses and bare 19-byte formats require `--passphrase`.

The `hex`, `b64`, and `binary` formats contain only the 19-byte secret. Without separately knowing its birthday and features, they are not sufficient to recover the original phrase (re-encoding a bare 19-byte secret requires an explicit `--birthday`); use `poly` or a storage format for self-contained output.

## SLIP-39

Split secrets (or generate fresh ones via `--random` / `--dice`) into single-share backups (`1/1` default), threshold sets (`T/N`), or multi-group sets (`GT:T/N,...`), with optional passphrase encryption and extendable shares. Input can be `--random` (even `16..=128` B, default `32`), `--dice` (even `16..=64` B, default `32`, `SHA-512("sidecar-slip39-dice-v1\0" || canonical_roll_digits)[..bytes]`, at least 50 rolls per 16 B), `--raw` bytes, hex, base64/base64url, or a validated typed key (`poly`, `ed25519`, `hmac`, `blake2b`, or `totp`, with optional `NAME=`). Typed `poly` records are serialized into Polyseed's 32-byte `polyseed_store` format so birthday, features, and checksum round-trip directly into `polyseed encode`; other typed keys split their raw secret bytes without storing the type header in the shares.

```sh
sidecar slip39 split --random --split 2/3 --passphrase
sidecar slip39 split --dice --split 2/3 --passphrase
sidecar slip39 split --split 2:2/3,1/2,2/5 --passphrase --extendable
sidecar slip39 split --in seed.bin --raw
```

Combine shares until the encoded threshold is met:

```sh
sidecar slip39 combine
sidecar slip39 combine --passphrase --check a1b2
sidecar slip39 combine --b64
sidecar slip39 combine --binary -o seed.bin
```

SLIP-39 secrets must have an even length from 16 through 128 bytes. For unencrypted typed `poly` input and any valid unencrypted 32-byte `polyseed_store` payload, `slip39 split` and `slip39 combine --check` use the same check as `polyseed encode` and `polyseed decode`: SHA-256 over the 19-byte Polyseed secret, not its storage metadata. Encrypted `polyseed_store` payloads and all other inputs hash the exact bytes split or recovered. Re-encoding the same unencrypted 19-byte secret with a different birthday or features therefore keeps the same check.

## SLIP-0021

Derive curve-agnostic hierarchical symmetric keys or child seeds (`16..=32` bytes, default `32`) from a `16..=128`-byte master seed (`m/...`) or a 32-byte delegated chaining key (`./...`, exported via `--delegate`):

```sh
sidecar slip21 --path m/ssh/laptop
sidecar slip21 --path m/0/poly/51/0 | sidecar polyseed encode
sidecar slip39 combine | sidecar slip21 --path "m/SLIP-0021/Master encryption key"
sidecar slip21 --path m/ssh --delegate | sidecar slip21 --path ./laptop
sidecar slip21 --path m/vault/0 --bytes 19 --binary -o secret.bin
```

Master seeds can be hex, base64/base64url, symmetric/seed typed keys (`blake2b`, `hmac`, `ed25519`), or `--raw` bytes. Leaf `poly`/`totp` typed keys and 32-byte `polyseed_store` blobs are refused as inputs. Paths ending in `.../poly/<birthday>/<features>` (`0..1023`, `0..7`) emit a typed `poly:BIRTHDAY:FEATURES:SECRET` record directly. `//m/` (`m/a//m/b`) re-roots a fresh SLIP-0021 master tree from the preceding node's 32-byte output key `I_R`; literal `/` and `\` inside a label are escaped as `\/` and `\\`. See [USAGE.md](USAGE.md) for subtree delegation workflows and standalone Python recovery.

## Secret handling

The CLI includes memory- and terminal-hygiene measures:

- secrets are prompted with echo disabled and are never accepted as argv values;
- secret buffers are pre-sized where required and zeroized on drop;
- piped input avoids `stdin`'s read-ahead buffer, and stdout uses direct unbuffered writes;
- signals restore the terminal and unwind before being re-raised;
- core dumps are disabled (`RLIMIT_CORE=0`), and same-user trace/debugger attach is blocked on Linux, FreeBSD, and macOS;
- output files are created exclusively with mode `0600`;
- raw binary output to a terminal is refused;
- cryptographic operations scrub dead stack frames.

The CLI targets Unix platforms (Linux, macOS, BSD).

## Security

Development was heavily guided/performed by large language models. Sidecar has not undergone an independent security audit. Its zeroization and stack scrubbing are best-effort measures, not a guarantee against every operating-system, allocator, hardware, or local-attacker scenario. Secret buffers are not page-locked with `mlock` and may be written to swap; use encrypted swap or no swap where appropriate.

Polyseed passphrase encryption uses a fixed salt and provides no authentication. A wrong passphrase can produce another syntactically valid secret, so record the displayed check value and use `--check` when recovering. Dice-derived secrets depend on genuinely fair, unpredictable rolls; hashing does not repair biased dice. Piped secrets may also be exposed by the sending process, shell logs, or process supervision.

Issues can be filed directly in Sidecar's GitHub issue tracker. Vulnerabilities in the SLIP-39 or Polyseed algorithms or reference implementations should also be reported to the relevant upstream project.

## Tests

```sh
cargo test --release
```

The suite includes the 45 official SLIP-39 vectors, the official SLIP-0021 vectors, Polyseed unit/reference vectors, and CLI roundtrips. Differential C-reference tests skip cleanly when their adjacent source checkouts or a C compiler are unavailable.

## Credits

SLIP-0039 and SLIP-0021 are by SatoshiLabs. The bundled SLIP-39 wordlist and official test vectors come from `trezor/python-shamir-mnemonic` (MIT, Copyright 2019 SatoshiLabs).

Polyseed is by Tevador (Apache 2.0), with BIP-39-derived wordlists (MIT). See `NOTICE` and `src/wordlist/polyseed/NOTICE`.

## License

Sidecar is available under the MIT License. See `LICENSE`.

Third-party attributions are in `NOTICE`, `licenses/` and `THIRD_PARTY_LICENSES.html`. Sidecar is independent and is not affiliated with or endorsed by SatoshiLabs, Trezor, Tevador, or the Monero project.
