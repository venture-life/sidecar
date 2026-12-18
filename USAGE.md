# Usage & Recovery Guide

`sidecar` provides three composable, offline primitives:

- `sidecar slip39 split|combine` — Shamir secret sharing into mnemonic shares (`16..=128` B even-length secrets).
- `sidecar slip21 --path m/...` — Curve-agnostic hierarchical symmetric key / seed derivation (`SLIP-0021`, `HMAC-SHA512`).
- `sidecar polyseed encode|decode` — 16-word Polyseed mnemonics, passphrase masking, `polyseed_keygen` derivation, and Monero keys/addresses.

Secrets are never passed on `argv`; every command prompts with echo disabled on a terminal or reads from a pipe / `--in FILE`.

---

## Common Workflows

### 1. Hierarchical Master Seed $\rightarrow$ Multiple Polyseed Wallets & Keys (`SLIP-39` + `SLIP-0021`)

Store a single high-entropy master seed (e.g. 32 bytes / 256 bits) as threshold SLIP-39 paper shares, then deterministically derive independent Polyseed wallets and 32-byte keys by path. Compromising any derived leaf key or Polyseed wallet reveals nothing about sibling paths or the master seed.

Create and split a fresh 32-byte master seed (from OS CSPRNG or dice rolls, without external pipes):

```sh
sidecar slip39 split --random --split 2/3 --passphrase -o master.shares
# Or from >= 100 six-sided-dice rolls (50 rolls per 16 bytes; --bytes 16..=64 even):
sidecar slip39 split --dice --split 2/3 --passphrase -o master.shares
```

Record the printed `check XXXX` alongside the shares, plus the canonical SLIP-0021 path printed on `stderr` for each derived child (for Polyseed, `--slip21 <PREFIX> --birthday ...` expands to `<PREFIX>/poly/<birthday>/<features>`, e.g. `m/0/poly/53/0`, which embeds both birthday and features directly in the path).

> **Note — `--birthday` formats:** Polyseed steps are `1/12` of an average Gregorian year (`30.44` days from `2021-11-01 12:00 UTC`), not exact calendar months. `--birthday YYYY-MM` maps 1-to-1 to the 1,024 step indices via `(year - 2021) * 12 + (month - 11)` (`2021-11` = `0` .. `2107-02` = `1023`), making it a memorable label for `--slip21`; because step boundaries fall between the 30th/31st and the 3rd, `sidecar` prints the exact `index:N (YYYY-MM-DD HH:MM UTC)` start time and warns if `YYYY-MM` has not started yet (use `--birthday now` or `YYYY-MM-DD`, evaluated at `00:00 UTC`, if funding immediately on the 1st–3rd).

Derive Polyseed wallet #0 and #1 directly from the shares without writing the master seed to disk:

```sh
# Prefix + --birthday expands to m/0/poly/53/0 and m/1/poly/53/0:
sidecar slip39 combine --passphrase --check a1b2 \
  | sidecar polyseed encode --slip21 m/0 --birthday 2026-04

sidecar slip39 combine --passphrase --check a1b2 \
  | sidecar polyseed encode --slip21 m/1 --birthday 2026-04 --coin wownero

# Recover later from the full path without needing --birthday (via --slip21 or `sidecar slip21`):
sidecar slip39 combine --passphrase --check a1b2 \
  | sidecar polyseed encode --slip21 m/0/poly/53/0

sidecar slip39 combine --passphrase --check a1b2 \
  | sidecar slip21 --path m/0/poly/53/0 \
  | sidecar polyseed encode
```

Derive 32-byte symmetric keys or Ed25519 signing seeds from the same master backup:

```sh
sidecar slip39 combine --passphrase --check a1b2 \
  | sidecar slip21 --path m/ssh/laptop -o laptop_seed.hex
```

If an application needs more than 32 bytes (for example, a 64-byte key or a 57-byte Ed448 seed), derive two sibling leaves (such as `m/app/key_A` and `m/app/key_B`) and concatenate their outputs.

### 2. Subtree Delegation (`--delegate` + `./...` Relative Paths)

Every SLIP-0021 node has two 32-byte halves: the **chaining key `I_L`** (`node[0..32]`, used only to derive child nodes) and the **output key `I_R`** (`node[32..64]`, returned by default).

Passing `--delegate` exports the 32-byte **chaining key `I_L`** at a prefix path (e.g. `m/ssh`), which can be handed to a team/device or split into SLIP-39 shares. Anyone holding that chaining key can derive descendants using an explicit **`./...` relative path**—without knowing their upstream path—producing the **exact same keys** as deriving the full `m/...` path from the root seed:

```sh
# Export and split the 32-byte chaining key at m/ssh:
sidecar slip21 --path m/ssh --delegate | sidecar slip39 split --split 2/3 -o ssh_team.shares

# Derive `./laptop` (or `./wallet0/poly/53/0`) from the delegated chaining key — identical to `m/ssh/...`:
sidecar slip39 combine < ssh_team.shares | sidecar slip21 --path ./laptop
sidecar slip39 combine < ssh_team.shares | sidecar polyseed encode --slip21 ./wallet0 --birthday 2026-04
sidecar slip39 combine < ssh_team.shares | sidecar slip21 --path ./wallet0/poly/53/0 | sidecar polyseed encode
```

*(By contrast, omitting `--delegate` exports `m/ssh`'s leaf output key `I_R`, which reveals neither `I_L(m/ssh)` nor any sibling or parent key.)*

> **Note — nested master paths (`m/...`) on an exported or delegated key:** If a 32-byte output key `I_R` (exported without `--delegate`, e.g. as a child wallet's master secret) is used as a fresh SLIP-0021 root seed (`HMAC-SHA512("Symmetric key seed", I_R)`), `//m/` re-roots in a single command without shell escaping:
> ```sh
> # Single-command nested master re-root from m/ssh's 32-byte output key I_R:
> sidecar slip21 --path m/ssh//m/ops/laptop
> # Equivalent two-stage pipeline:
> sidecar slip21 --path m/ssh | sidecar slip21 --path m/ops/laptop
> ```
> If a downstream holder was instead given a `--delegate` chaining key `I_L` (or a `< 32`-byte `--bytes N` secret) and mistakenly ran `--path m/ops/laptop` instead of `--path ./ops/laptop`, recover by piping the two stages explicitly:
> ```sh
> sidecar slip21 --path m/ssh --delegate | sidecar slip21 --path m/ops/laptop
> ```

### 3. Backing Up an Existing Polyseed Phrase into SLIP-39 Shares

Usually only one layer carries a passphrase—either SLIP-39 encrypts an unencrypted Polyseed, or SLIP-39 splits an already passphrase-protected Polyseed.

#### Option A: Store unencrypted `polyseed_store` inside SLIP-39

For an unencrypted Polyseed phrase, protect the shares with a SLIP-39 passphrase (or omit `--passphrase` for plain threshold shares):

```sh
# Prompted interactively (decode to a 0600 file if adding a SLIP-39 passphrase):
sidecar polyseed decode -o poly.txt
sidecar slip39 split --in poly.txt --split 2/3 --passphrase
rm poly.txt

# Or without a SLIP-39 passphrase (single pipeline, including decrypting an encrypted phrase first):
sidecar polyseed decode --passphrase --check c3d4 \
  | sidecar slip39 split --split 2/3
```

> **Note on interactive passphrases and pipes:** When `stdin` is piped (`cmd1 | cmd2`), `cmd2` reads from the pipe rather than the terminal. Whenever `cmd2` needs to prompt interactively (such as `--passphrase`), pass the intermediate value via `-o` / `--in` as above instead of piping into `cmd2 --passphrase` (this applies if you ever combine both a Polyseed passphrase and a SLIP-39 passphrase as well).

Both `polyseed decode` and `slip39 split` display the same `check c3d4` (first 4 hex digits of `SHA-256` of the 19-byte unencrypted Polyseed secret).

Recover back to the 16-word phrase:

```sh
sidecar slip39 combine --passphrase --check c3d4 \
  | sidecar polyseed encode
```

#### Option B: Preserve Polyseed's own passphrase encryption (`--no-decrypt`)

To split or translate a passphrase-protected Polyseed phrase without entering or exposing its Polyseed passphrase:

```sh
# Split into SLIP-39 shares while keeping the Polyseed payload encrypted:
sidecar polyseed decode --no-decrypt \
  | sidecar slip39 split --split 2/3

# Recover the exact original encrypted 16-word phrase:
sidecar slip39 combine --check e5f6 \
  | sidecar polyseed encode
```

Notes on `--no-decrypt`:

- `--no-decrypt` only permits self-describing formats (`poly`, `storage`, `storage-binary`) so the `ENCRYPTED` flag is never separated from the ciphertext.
- No Polyseed `check` is printed on `--no-decrypt` or when re-encoding an encrypted payload (Polyseed's seed check is defined only over the unencrypted 19-byte secret). SLIP-39's `check e5f6` covers the exact 32-byte `polyseed_store` blob instead.
- You can also translate an encrypted Monero phrase to another language or coin without decrypting:
  ```sh
  sidecar polyseed encode --language es --coin aeon
  ```

### 4. Inspecting Wallet Keys and Offline Monero Addresses

```sh
# 32-byte polyseed_keygen PBKDF2-SHA256 output:
sidecar polyseed decode --format key

# Monero private spend key (reduced mod l) and private view key:
sidecar polyseed decode --format spendkey
sidecar polyseed decode --format viewkey

# Offline Monero mainnet primary address (0,0 -> 4...) and subaddress (0,1 -> 8...):
sidecar polyseed decode --format address
sidecar polyseed decode --format address --index 0,1
```

---

## SLIP-0021 Path Rules

- **Master paths (`m/label1/label2/...`):** start with `m/` followed by at least one non-empty UTF-8 label (e.g. `m/0/poly/53/0`, `m/SLIP-0021/Master encryption key`) and require a `16..=128`-byte master seed.
- **Relative paths (`./label1/label2/...`):** start with `./` followed by at least one non-empty UTF-8 label (e.g. `./laptop`, `./m/laptop`) and step directly from a 32-byte chaining key exported via `sidecar slip21 --delegate`. Bare paths without `m/` or `./` are rejected so omitting `m/` on a master seed is caught immediately.
- **Nested master re-root (`...//m/...`):** `//m/` between non-empty child segments (e.g. `m/ssh//m/ops/laptop`) re-initializes a fresh SLIP-0021 master node from the preceding node's 32-byte output key `I_R` (`HMAC-SHA512("Symmetric key seed", I_R)`), matching `sidecar slip21 --path m/ssh | sidecar slip21 --path m/ops/laptop`.
- **Polyseed tail (`.../poly/<birthday>/<features>`):** the segment `"poly"` is reserved for the canonical tail `.../poly/<0..1023>/<0..7>` (no leading zeros). On `sidecar slip21`, a `.../poly/<B>/<F>` path outputs a typed `poly:B:F:SECRET` record (`--delegate`, `--bytes`, `--b64`, and `--binary` are rejected). On `sidecar polyseed encode --slip21`, passing a non-`poly` prefix with `--birthday` (and optional `--features`) expands to `<PREFIX>/poly/<birthday>/<features>`, whereas passing a full `.../poly/<B>/<F>` path needs no `--birthday` flag.
- `/` separates labels; empty segments (`m/`, `./`, `m//a`, `.//a`, `m/a//b`, `m/a/`, `./a/`) and ASCII control characters (`0x00..=0x1f`, `0x7f`) are rejected.
- Literal `/` and `\` inside a label are escaped as `\/` and `\\` (remember shell quoting when passing backslashes on the command line).
- Leaf `poly` / `totp` typed keys and 32-byte `polyseed_store` records are refused as SLIP-0021 inputs.

---

## Check Values (`check XXXX`)

`check XXXX` is the first 2 bytes (4 lowercase hex digits) of `SHA-256` of the secret payload:

| Command / Payload | Bytes hashed for `check XXXX` |
|---|---|
| `polyseed encode` / `decode` (unencrypted or decrypted) | 19-byte canonical unencrypted Polyseed secret |
| `polyseed encode` / `decode --no-decrypt` (still encrypted) | *(omitted — plaintext secret is not present)* |
| `slip39 split` / `combine` on unencrypted `poly` or `polyseed_store` | 19-byte canonical unencrypted Polyseed secret |
| `slip39 split` / `combine` on encrypted `polyseed_store` or other secrets | Exact bytes split / recovered (`16..=128` B) |
| `slip21 --path .../poly/<B>/<F>` | 19-byte canonical unencrypted Polyseed secret |
| `slip21 --path PATH [--bytes N]` (non-`poly`) | Exact `N` output bytes (`16..=32` B; `I_L` when `--delegate`, `I_R` otherwise) |

---

## Emergency Recovery Without `sidecar`

Every primitive in `sidecar` follows open specifications and standard cryptographic primitives (`HMAC-SHA512`, `PBKDF2-HMAC-SHA256`, `SHA-256`) and can be reproduced with Python 3's standard library alone (plus `shamir-mnemonic` for SLIP-39 shares or any Polyseed-compatible wallet).

### 1. Recovering SLIP-39 Shares

Use SatoshiLabs' reference implementation (`pip install shamir-mnemonic` or the `trezor/python-shamir-mnemonic` repository):

```sh
shamir recover
```

This outputs the hex master secret (either your `16..=128` B master seed, or a 32-byte `polyseed_store` blob starting with `504f4c5953454544`, ASCII `"POLYSEED"`).

### 2. Reproducing `SLIP-0021` Key & Polyseed Secret Derivation (Python 3 stdlib)

#### A. From the master seed (`--path m/0/poly/51/0`)

```python
import hashlib, hmac

master_seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
labels = ["0", "poly", "51", "0"]  # path: m/0/poly/51/0  (2026-02 -> index 51, features 0)

node = hmac.new(b"Symmetric key seed", master_seed, hashlib.sha512).digest()
for label in labels:
    node = hmac.new(node[:32], b"\x00" + label.encode("utf-8"), hashlib.sha512).digest()

derived_key_32 = node[32:64]  # raw 32-byte node I_R (for non-`poly` paths, `sidecar slip21` outputs this)

# Canonical 150-bit Polyseed secret (matches `sidecar slip21 --path m/0/poly/51/0`
# and `sidecar polyseed encode --slip21 m/0 --birthday 2026-02`):
polyseed_secret = derived_key_32[:18] + bytes([derived_key_32[18] & 0x3F])
print("Polyseed secret:     ", polyseed_secret.hex())
print("Polyseed check:      ", hashlib.sha256(polyseed_secret).hexdigest()[:4])
```

#### B. From a delegated chaining key when the master seed is unavailable (`--path ./laptop`)

If you hold a 32-byte `--delegate` chaining key (`I_L` at e.g. `m/ssh`, recovered from `ssh_team.shares`) without the root master seed, skip the `"Symmetric key seed"` master step and key the first `HMAC-SHA512` directly with that 32-byte chaining key *(note: a normal non-`--delegate` leaf output key `I_R` cannot derive child keys)*:

```python
import hashlib, hmac

delegated_chain_key = bytes.fromhex("...")  # 32-byte key from `slip21 --delegate`
rel_labels = ["laptop"]                     # relative path: ./laptop

node = delegated_chain_key
for label in rel_labels:
    node = hmac.new(node[:32], b"\x00" + label.encode("utf-8"), hashlib.sha512).digest()

derived_key_32 = node[32:64]  # identical to `m/ssh/laptop` from the master seed
print("SLIP-0021 key (32 B):", derived_key_32.hex())
print("SLIP-0021 check:     ", hashlib.sha256(derived_key_32).hexdigest()[:4])
```

### 3. Dice Derivations (SLIP-39 and Polyseed, Python 3 stdlib)

Both `--dice` modes strip ASCII whitespace from the roll digits (`'1'`..`'6'`) and hash them with a versioned, null-terminated binary domain tag:

- **Polyseed (`polyseed encode --dice`, `>= 60` rolls):**
  `SHA-256("sidecar-polyseed-dice-v1\0" || canonical_roll_digits)` — the first 19 digest bytes are taken and the top two bits of byte 18 are cleared (`secret[18] &= 0x3f`, leaving 150 canonical bits). Note that the `0x3f` masking is optional if feeding `secret.hex()` to `sidecar polyseed encode --birthday ...`, which canonicalizes bare 19-byte entropy automatically (with a warning if modified).
- **SLIP-39 (`slip39 split --dice [--bytes N]`, even `16..=64` B, default `32` B, `>= ceil(N * 50 / 16)` rolls):**
  `SHA-512("sidecar-slip39-dice-v1\0" || canonical_roll_digits)[..N]`.

```python
import hashlib

# SLIP-39 dice (`--bytes N`, even 16..=64, default 32; >= ceil(N * 50 / 16) digits in '1'..'6'):
s39_rolls = b"12345" * 20  # 100 rolls for N = 32 bytes
n = 32
s39_secret = hashlib.sha512(b"sidecar-slip39-dice-v1\0" + s39_rolls).digest()[:n]
print("SLIP-39 secret:", s39_secret.hex())
print("SLIP-39 check: ", hashlib.sha256(s39_secret).hexdigest()[:4])

# Polyseed dice (19 bytes / 150 bits; >= 60 digits in '1'..'6'):
poly_rolls = b"1" * 60
digest = hashlib.sha256()
digest.update(b"sidecar-polyseed-dice-v1\0")
digest.update(poly_rolls)
polyseed_secret = digest.digest()[:19]
polyseed_secret = polyseed_secret[:18] + bytes([polyseed_secret[18] & 0x3F])
print("Polyseed secret:", polyseed_secret.hex())
print("Polyseed check: ", hashlib.sha256(polyseed_secret).hexdigest()[:4])
```

### 4. Deriving the 32-byte Wallet Root Key (`polyseed_keygen`) Without a Polyseed Library

Once you have the 19-byte unencrypted `polyseed_secret` (from SLIP-0021, dice, or bytes `10..29` of an unencrypted 32-byte `polyseed_store` record), plus `coin` (`0` = Monero), `birthday` index (`0..1023`, where `2021-11` is `0` and each calendar month increments by `1`: `(year - 2021) * 12 + (month - 11)`), and user `features` (`0..7`), you can run `scripts/polyseed_keygen.py` or this standalone snippet:

```python
import hashlib

# Unmask first if the 19-byte payload is still Polyseed-passphrase-encrypted:
# import unicodedata
# mask = hashlib.pbkdf2_hmac(
#     "sha256",
#     unicodedata.normalize("NFKD", passphrase).encode("utf-8"),
#     b"POLYSEED mask\0\xff\xff",
#     10_000,
#     dklen=32,
# )
# polyseed_secret = bytes(a ^ b for a, b in zip(encrypted_secret, mask[:19]))
# polyseed_secret = polyseed_secret[:18] + bytes([polyseed_secret[18] & 0x3F])

coin = 0          # Monero = 0, Aeon = 1, Wownero = 2, Beldex = 3
birthday = 51     # e.g. 2026-02 -> (2026 - 2021) * 12 + (2 - 11) = 51
features = 0      # user features 0..7

password = polyseed_secret.ljust(32, b"\0")
salt = (
    b"POLYSEED key\0\xff\xff\xff"
    + coin.to_bytes(4, "little")
    + birthday.to_bytes(4, "little")
    + features.to_bytes(4, "little")
    + b"\0\0\0\0"
)
wallet_key = hashlib.pbkdf2_hmac("sha256", password, salt, 10_000, dklen=32)
print("polyseed_keygen (32 B):", wallet_key.hex())

# Monero private spend key = wallet_key reduced mod Ed25519 group order l:
L = 2**252 + 27742317777372353535851937790883648493
spend_key = (int.from_bytes(wallet_key, "little") % L).to_bytes(32, "little")
print("Monero spendkey (32 B):", spend_key.hex())
```
