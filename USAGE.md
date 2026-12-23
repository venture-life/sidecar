# Usage & Recovery Guide

## How the Primitives Fit Together

`sidecar` provides three offline primitives that compose over stdin/stdout (or `0600` files via `-o` / `--in`) without ever placing secrets on `argv`:

- **`slip39 split|combine`** — backs up any even-length secret (`16..=128` B) as threshold mnemonic shares.
- **`slip21 --path ...`** — derives independent child keys, child seeds, or typed `poly` records from a master seed (`HMAC-SHA512`).
- **`polyseed encode|decode`** — converts between 16-word Polyseed phrases, typed `poly` / `polyseed_store` records, and Monero keys/addresses.

Two layouts cover almost every setup:

1. **One master backup $\rightarrow$ many wallets and keys (`SLIP-39` + `SLIP-0021`):** back up a single 32-byte master seed in SLIP-39 shares, then derive Polyseed wallets (`m/0/poly/53/0`) and symmetric/signing seeds (`m/ssh/laptop`) deterministically by path. Compromising any derived leaf reveals nothing about sibling paths or the master seed.
2. **Backing up an existing Polyseed phrase (`Polyseed` $\leftrightarrow$ `SLIP-39`):** decode a 16-word phrase into a self-describing `poly` record (`poly:BIRTHDAY:FEATURES:SECRET`) and split it into SLIP-39 shares, preserving its birthday, features, and optional Polyseed encryption.

> **Interactive prompts & pipes:** When `stdin` is a pipe (`cmd1 | cmd2`), `cmd2` reads the piped secret rather than the terminal. Whenever `cmd2` needs an interactive prompt (such as `--passphrase`), pass the intermediate value through a `0600` file (`cmd1 -o tmp.txt && cmd2 --in tmp.txt --passphrase && rm tmp.txt`).

---

## Common Workflows

### 1. Master Seed $\rightarrow$ Polyseed Wallets & Keys

Create and split a 32-byte master seed (from OS CSPRNG or `>= 100` dice rolls; 50 rolls per 16 bytes for `--bytes 16..=64` even):

```sh
sidecar slip39 split --random --split 2/3 --passphrase -o master.shares
# Or from dice:
sidecar slip39 split --dice --split 2/3 --passphrase -o master.shares
```

Record the printed `check XXXX` alongside the shares, plus each child's canonical SLIP-0021 path printed on `stderr` (e.g. `m/0/poly/53/0`).

Derive Polyseed wallets and 32-byte keys directly from the shares:

```sh
# Create wallet #0 and #1 (expands to m/0/poly/53/0 and m/1/poly/53/0):
sidecar slip39 combine --passphrase --check a1b2 \
  | sidecar polyseed encode --slip21 m/0 --birthday 2026-04

sidecar slip39 combine --passphrase --check a1b2 \
  | sidecar polyseed encode --slip21 m/1 --birthday 2026-04 --coin wownero

# Recover wallet #0 later from the recorded path (no --birthday flag needed):
sidecar slip39 combine --passphrase --check a1b2 \
  | sidecar polyseed encode --slip21 m/0/poly/53/0

# Derive a 32-byte symmetric key or Ed25519 seed:
sidecar slip39 combine --passphrase --check a1b2 \
  | sidecar slip21 --path m/ssh/laptop -o laptop_seed.hex
```

*(For keys longer than 32 bytes, derive sibling leaves such as `m/app/0` and `m/app/1` and concatenate them.)*

### 2. Child Seeds (`I_R` + `//m/`) vs. Subtree Delegation (`--delegate` + `./...`)

Every SLIP-0021 node has two isolated 32-byte halves: the **chaining key `I_L`** (`node[0..32]`, used to step child labels) and the **output key `I_R`** (`node[32..64]`, emitted by default). Both isolate parents and siblings, but serve different roles:

#### A. Minting a standalone child master seed (`I_R`, default — recommended for most cases)

Use normal `sidecar slip21` output (`I_R`) when handing a 32-byte seed to another wallet, person, or SLIP-39 backup. The recipient treats it as an ordinary master seed with standard `m/...` paths, while the root holder can still reach any key inside that child tree in one command via **`//m/`**:

```sh
# Export a standalone 32-byte child master seed at m/team:
sidecar slip21 --path m/team | sidecar slip39 split --split 2/3 -o team_seed.shares

# Recipient uses normal master paths (`m/...`):
sidecar slip39 combine < team_seed.shares | sidecar slip21 --path m/ops/laptop

# Root seed holder derives the exact same key in one step with `//m/`:
sidecar slip21 --path m/team//m/ops/laptop
```

#### B. Delegating a branch of a single shared tree (`--delegate` `I_L` + `./...`)

Use `--delegate` only when a hot machine or service should derive descendants that land on the **exact same plain `m/...` paths** as the cold root (without a nested `//m/` master step), or when `I_R` at the parent node is already used as a separate key:

```sh
# Export the 32-byte chaining key I_L at m/ssh:
sidecar slip21 --path m/ssh --delegate -o ssh_chain.hex

# Derive descendants with `./...` — bit-for-bit identical to `m/ssh/laptop` and `m/ssh/0/poly/53/0`:
sidecar slip21 --in ssh_chain.hex --path ./laptop
sidecar polyseed encode --in ssh_chain.hex --slip21 ./0/poly/53/0
```

*(If a holder of a `--delegate` chaining key `I_L` or `< 32`-byte `--bytes N` output mistakenly derived `m/...` instead of `./...`, recover via two-stage piping: `sidecar slip21 --path m/ssh --delegate | sidecar slip21 --path m/...`.)*

### 3. Backing Up an Existing Polyseed Phrase into SLIP-39 Shares

Usually only one layer carries a passphrase—either SLIP-39 protects an unencrypted Polyseed, or SLIP-39 splits an already passphrase-encrypted Polyseed:

```sh
# Option A — Unencrypted Polyseed protected by a SLIP-39 passphrase:
sidecar polyseed decode -o poly.txt
sidecar slip39 split --in poly.txt --split 2/3 --passphrase
rm poly.txt
# Recover (`check` covers the 19-byte unencrypted Polyseed secret on both ends):
sidecar slip39 combine --passphrase --check c3d4 | sidecar polyseed encode

# Option B — Keep Polyseed's own passphrase encryption (`--no-decrypt`):
sidecar polyseed decode --no-decrypt | sidecar slip39 split --split 2/3
# Recover the exact encrypted 16-word phrase (`check` covers the 32-byte storage blob):
sidecar slip39 combine --check e5f6 | sidecar polyseed encode
```

`--no-decrypt` is restricted to self-describing formats (`poly`, `storage`, `storage-binary`) so the `ENCRYPTED` flag is never separated from the ciphertext, and omits the Polyseed check (which is defined only over the plaintext secret). Encrypted Monero phrases can also be translated across languages or coins without decrypting (`sidecar polyseed encode --language es --coin aeon`).

### 4. Inspecting Wallet Keys and Offline Monero Addresses

```sh
sidecar polyseed decode --format key                  # 32-byte polyseed_keygen PBKDF2 output
sidecar polyseed decode --format spendkey             # Monero private spend key (reduced mod l)
sidecar polyseed decode --format viewkey              # Monero private view key
sidecar polyseed decode --format address              # Monero mainnet primary address (0,0 -> 4...)
sidecar polyseed decode --format address --index 0,1  # Monero subaddress (0,1 -> 8...)
```

---

## SLIP-0021 Path Reference

| Form | Input required | Meaning |
|---|---|---|
| `m/<label>/...` | `16..=128` B master seed | Standard SLIP-0021 master path (`HMAC-SHA512("Symmetric key seed", S)`). |
| `./<label>/...` | `32` B `--delegate` key (`I_L`) | Relative path from a delegated chaining key (`./b` from `m/a` == `m/a/b`). |
| `...//m/<label>/...` | *(inline re-root)* | Re-roots a fresh SLIP-0021 master node from the preceding node's 32 B `I_R`. |
| `.../poly/<B>/<F>` | *(tail grammar)* | Reserved `"poly"` tail (`B` in `0..1023`, `F` in `0..7`, canonical decimal); `slip21` outputs `poly:B:F:SECRET` (`--delegate`/`--bytes`/`--b64`/`--binary` rejected). |

- `/` separates segments; bare `m` / `.`, empty segments (`m//a`, `m/a//b`, `m/a/`), and ASCII control characters (`0x00..=0x1f`, `0x7f`) are rejected.
- Literal `/` and `\` inside a label are escaped as `\/` and `\\` (quote backslashes in your shell).
- Leaf `poly` / `totp` typed keys and 32-byte `polyseed_store` blobs are refused as SLIP-0021 inputs.

---

## Polyseed Path Grammar & Typed `poly` Records

In Polyseed, PBKDF2 key generation is domain-separated by the wallet's **birthday step** (`0..1023`), **feature bits** (`0..7`), and **coin**. A bare 19-byte secret without its birthday and features cannot reproduce the wallet.

To keep SLIP-0021 Polyseed derivations self-contained in a single path string, `sidecar` reserves the `"poly"` path segment for the tail:

```text
<PREFIX>/poly/<birthday>/<features>
# e.g. m/0/poly/53/0   (wallet 0, birthday index 53 = 2026-04, features 0)
```

At that node, `sidecar` takes the first 19 bytes of the 32-byte SLIP-0021 output key `I_R` and clears the top two bits of byte 18 (`secret[18] &= 0x3f`) to form a canonical 150-bit Polyseed secret:

- **`sidecar slip21 --path m/0/poly/53/0`** outputs a self-describing typed record:
  ```text
  poly:53:0:<base64url_19B_secret>
  ```
  which pipes directly into `sidecar polyseed encode` (to get the 16-word phrase) or `sidecar slip39 split` (which packs it into Polyseed's 32-byte `polyseed_store` format).
- **`sidecar polyseed encode --slip21 <PREFIX> --birthday <WHEN>`** computes the step index from `<WHEN>` (`now`, `YYYY-MM`, `YYYY-MM-DD`, or `index:N`), expands `<PREFIX>` to `<PREFIX>/poly/<birthday>/<features>`, and prints the full canonical path on `stderr` so you can record it. `<PREFIX>` may also be the bare root (`m` / `.`) or end in `//m` (e.g. `m/xmr/0//m`), expanding to `m/poly/<B>/<F>`, `./poly/<B>/<F>`, or `m/xmr/0//m/poly/<B>/<F>` respectively.
- **`sidecar polyseed encode --slip21 <PREFIX>/poly/<B>/<F>`** recovers directly from the recorded path without needing `--birthday` or `--features`.

### `--birthday` Formats & Step Boundaries

Polyseed steps are `1/12` of an average Gregorian year (`2,629,746` s $\approx 30.44$ days from `2021-11-01 12:00 UTC`), not exact calendar months:

- `YYYY-MM` (`2021-11`..`2107-02`) maps 1-to-1 to step indices `0..1023` via `(year - 2021) * 12 + (month - 11)`. Because step starts drift between the 30th/31st and the 3rd, `sidecar` prints `index:N / YYYY-MM (starts YYYY-MM-DD HH:MM UTC)` and warns if the chosen step has not started yet.
- `YYYY-MM-DD` (`2021-11-01`..`2107-03-03`) is evaluated at `00:00 UTC` so a date never resolves to a step that starts later that day.
- `now` selects the step active at the current system clock (use `now` or `YYYY-MM-DD` if funding a new wallet immediately on the 1st–3rd of a month).
- `index:N` specifies `0..1023` directly.

---

## Check Values (`check XXXX`)

`check XXXX` is the first 2 bytes (4 lowercase hex digits) of `SHA-256`:

| Command / Payload | Bytes hashed for `check XXXX` |
|---|---|
| `polyseed encode` / `decode` (unencrypted or decrypted) | 19-byte canonical unencrypted Polyseed secret |
| `polyseed encode` / `decode --no-decrypt` (still encrypted) | *(omitted — plaintext secret is not available)* |
| `slip39 split` / `combine` on unencrypted `poly` or `polyseed_store` | 19-byte canonical unencrypted Polyseed secret |
| `slip39 split` / `combine` on encrypted `polyseed_store` or other secrets | Exact bytes split / recovered (`16..=128` B) |
| `slip21 --path .../poly/<B>/<F>` | 19-byte canonical unencrypted Polyseed secret |
| `slip21 --path PATH [--bytes N]` (non-`poly`) | Exact `N` output bytes (`16..=32` B; `I_L` when `--delegate`, `I_R` otherwise) |

---

## Emergency Recovery Without `sidecar`

Every primitive uses standard algorithms (`HMAC-SHA512`, `PBKDF2-HMAC-SHA256`, `SHA-256`, `SHA-512`) reproducible with Python 3's standard library (plus `pip install shamir-mnemonic` for SLIP-39 shares: `shamir recover`).

### 1. SLIP-0021 Keys, `//m/` Re-roots, `--delegate`, and Polyseed Secrets

```python
import base64, hashlib, hmac

def derive_slip21(seed_or_chain: bytes, steps: list[str | None], *, relative: bool = False) -> bytes:
    """Walk SLIP-0021 steps (`None` represents a `//m/` master re-root from I_R)."""
    node = seed_or_chain if relative else hmac.new(b"Symmetric key seed", seed_or_chain, hashlib.sha512).digest()
    for step in steps:
        if step is None:  # `//m/` re-roots from the preceding node's 32-byte output key I_R
            node = hmac.new(b"Symmetric key seed", node[32:64], hashlib.sha512).digest()
        else:
            node = hmac.new(node[:32], b"\x00" + step.encode("utf-8"), hashlib.sha512).digest()
    return node  # node[:32] = I_L (--delegate), node[32:64] = I_R (default 32 B output)

master_seed = bytes.fromhex("000102030405060708090a0b0c0d0e0f")

# Example: `m/0/poly/51/0` (for `YYYY-MM`, birthday = (year - 2021) * 12 + (month - 11))
# (For `m/team//m/0/poly/51/0`, pass `["team", None, "0", "poly", "51", "0"]`;
#  for `./0/poly/51/0` from a 32 B `--delegate` key, pass `relative=True`.)
node = derive_slip21(master_seed, ["0", "poly", "51", "0"])
polyseed_secret = node[32:50] + bytes([node[50] & 0x3F])
b64 = base64.urlsafe_b64encode(polyseed_secret).rstrip(b"=").decode()
print(f"poly:51:0:{b64}")
print("check:", hashlib.sha256(polyseed_secret).hexdigest()[:4])
```

### 2. Dice Derivations (SLIP-39 and Polyseed)

Whitespace is stripped from roll digits (`'1'`..`'6'`) before hashing with a null-terminated domain tag:

```python
import hashlib

# SLIP-39 (`--bytes N`, even 16..=64, default 32; >= ceil(N * 50 / 16) rolls):
s39_rolls, n = b"12345" * 20, 32
s39_secret = hashlib.sha512(b"sidecar-slip39-dice-v1\0" + s39_rolls).digest()[:n]
print("SLIP-39:", s39_secret.hex(), "check:", hashlib.sha256(s39_secret).hexdigest()[:4])

# Polyseed (19 bytes / 150 canonical bits; >= 60 rolls):
poly_rolls = b"1" * 60
d = hashlib.sha256(b"sidecar-polyseed-dice-v1\0" + poly_rolls).digest()[:19]
polyseed_secret = d[:18] + bytes([d[18] & 0x3F])
print("Polyseed:", polyseed_secret.hex(), "check:", hashlib.sha256(polyseed_secret).hexdigest()[:4])
```

### 3. Wallet Keys (`polyseed_keygen`) Without a Polyseed Library

Given the 19-byte unencrypted `polyseed_secret` (or bytes `10..29` of an unencrypted 32-byte `polyseed_store` blob starting with ASCII `"POLYSEED"`), `coin`, `birthday` (`0..1023`), and user `features` (`0..7`), run `scripts/polyseed_keygen.py` or:

```python
import hashlib

# If Polyseed-passphrase-encrypted, unmask first:
# import unicodedata
# mask = hashlib.pbkdf2_hmac(
#     "sha256", unicodedata.normalize("NFKD", passphrase).encode("utf-8"),
#     b"POLYSEED mask\0\xff\xff", 10_000, dklen=32,
# )
# polyseed_secret = bytes(a ^ b for a, b in zip(encrypted_secret, mask[:19]))
# polyseed_secret = polyseed_secret[:18] + bytes([polyseed_secret[18] & 0x3F])

coin, birthday, features = 0, 51, 0  # Monero=0, Aeon=1, Wownero=2, Beldex=3
salt = (
    b"POLYSEED key\0\xff\xff\xff"
    + coin.to_bytes(4, "little")
    + birthday.to_bytes(4, "little")
    + features.to_bytes(4, "little")
    + b"\0\0\0\0"
)
wallet_key = hashlib.pbkdf2_hmac("sha256", polyseed_secret.ljust(32, b"\0"), salt, 10_000, dklen=32)
L = 2**252 + 27742317777372353535851937790883648493
spend_key = (int.from_bytes(wallet_key, "little") % L).to_bytes(32, "little")
print("polyseed_keygen:", wallet_key.hex())
print("Monero spendkey:", spend_key.hex())
```
