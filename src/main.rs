//! sidecar — standalone SLIP-39, SLIP-0021 and Polyseed secret/mnemonic tool.

#[cfg(not(unix))]
compile_error!("sidecar's CLI requires a Unix platform");

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};

use clap::{Parser, Subcommand};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    version,
    about = "sidecar — standalone SLIP-39, SLIP-0021 and Polyseed tools",
    after_help = "Secrets are prompted or read from stdin/files, never argv."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Standalone SLIP-39 secret <-> word-share converter
    #[command(subcommand)]
    Slip39(Slip39Cmd),
    /// Derive a symmetric key or seed from a master seed via SLIP-0021
    Slip21(Slip21Args),
    /// Standalone Polyseed secret <-> 16-word phrase converter
    #[command(subcommand)]
    Polyseed(PolyseedCmd),
}

#[derive(clap::Args)]
#[command(
    override_usage = "sidecar slip21 --path <PATH> [OPTIONS]",
    after_help = "Implements SLIP-0021 (HMAC-SHA512, key \"Symmetric key seed\", 0x00 || label).\n\
    Master paths (`m/label1/...`) read a 16..=128 B master seed.\n\
    Relative paths (`./label1/...`) read a 32 B delegated chaining key\n\
    from `--delegate`, so `m/a` (--delegate) -> `./b` equals `m/a/b`.\n\
    `//m/` (`m/a//m/b`) re-roots a fresh SLIP-0021 master tree from the\n\
    preceding node's 32 B output key I_R.\n\
    Paths ending in `.../poly/<birthday>/<features>` (`0..1023`, `0..7`)\n\
    emit a typed `poly:BIRTHDAY:FEATURES:SECRET` record.\n\
    32-byte Polyseed storage records and poly/totp typed keys are refused as inputs.\n\
    Escape literal '/' or '\\' inside a label as '\\/' and '\\\\'.\n\n\
    Examples:\n  \
    sidecar slip39 combine | sidecar slip21 --path m/ssh/laptop\n  \
    sidecar slip21 --path m/0/poly/61/0 | sidecar polyseed encode\n  \
    sidecar slip21 --path \"m/SLIP-0021/Master encryption key\"\n  \
    sidecar slip21 --path m/ssh --delegate | sidecar slip21 --path ./laptop"
)]
struct Slip21Args {
    /// Path: `m/label1/...` from a master seed, or `./label1/...` from a `--delegate` chaining key
    #[arg(long, value_parser = sidecar::slip21::Path::parse, value_name = "PATH")]
    path: sidecar::slip21::Path,
    /// Output the 32-byte chaining key I_L (for relative-path subtree delegation) instead of the output key I_R
    #[arg(long, conflicts_with = "bytes")]
    delegate: bool,
    /// Output length in bytes, 16..=32 (default 32)
    #[arg(long, value_parser = parse_slip21_bytes, value_name = "N")]
    bytes: Option<usize>,
    /// Output base64url (no padding) instead of lowercase hex
    #[arg(long, conflicts_with = "binary")]
    b64: bool,
    /// Output raw derived bytes (not to a terminal)
    #[arg(long)]
    binary: bool,
    /// Read the master seed (or delegated chaining key) from this file instead of prompting / stdin
    #[arg(long = "in", value_name = "FILE")]
    input: Option<PathBuf>,
    /// Treat the input (stdin or `--in FILE`) as exact raw bytes
    #[arg(long)]
    raw: bool,
    /// Write the derived key here instead of stdout (created 0600; refuses to overwrite)
    #[arg(short, long)]
    out: Option<PathBuf>,
}

/// `sidecar slip39 …`: standalone SLIP-39 secret <-> word-share sidecar.
#[derive(Subcommand)]
enum Slip39Cmd {
    /// Encode (or `--random` / `--dice` generate) a secret into SLIP-39 word shares
    #[command(
        after_help = "Default is `1/1` (one paper backup share with a 30-bit RS1024 checksum):\n  \
        20 words for 16 B, 33 words for 32 B, 59 words for 64 B.\n\
        `--split T/N` makes one threshold group; `--split GT:T/N,...` makes a multi-group set.\n\
        SLIP-39 requires an even secret length between 16 and 128 bytes.\n\
        `--random` generates a fresh secret (default 32 B; `--bytes 16..=128` even).\n\
        `--dice` hashes six-sided-dice rolls via SHA-512 (default 32 B / >=100 rolls;\n  \
        `--bytes 16..=64` even, at least 50 rolls per 16 bytes).\n\
        Typed `poly:...` input is split as 32-byte `polyseed_store`; for unencrypted Polyseed\n\
        storage its `check` covers the 19-byte secret, while encrypted Polyseed storage and\n\
        other inputs hash the exact bytes split.\n\n\
        Examples:\n  \
        sidecar slip39 split --random --split 2/3 --passphrase\n  \
        sidecar slip39 split --dice --split 2/3 --passphrase\n  \
        ./ed25519_seed.py ~/.ssh/id_ed25519 --decrypt | sidecar slip39 split\n  \
        sidecar slip39 split --split 2:2/3,1/2,2/5 --passphrase --extendable\n  \
        sidecar slip39 split --in key.bin --raw"
    )]
    #[command(override_usage = "sidecar slip39 split [OPTIONS]")]
    Split {
        /// `T/N` (one group), or `GT:T/N,T/N,...` for 2..=16 groups (default 1/1)
        #[arg(long, value_parser = parse_slip39_split, default_value = "1/1", value_name = "SPEC")]
        split: Slip39Split,
        /// Prompt for a SLIP-39 passphrase (typed twice, NFKD printable ASCII)
        #[arg(long)]
        passphrase: bool,
        /// Set SLIP-39's extendable-backup flag (excludes the identifier from the encryption salt)
        #[arg(long)]
        extendable: bool,
        /// Generate a fresh random secret (default 32 B; use `--bytes` for even 16..=128)
        #[arg(long, conflicts_with_all = ["input", "raw"])]
        random: bool,
        /// Hash dice rolls (digits 1-6, whitespace ignored; >= 50 per 16 B) into a secret
        #[arg(long, conflicts_with_all = ["random", "input", "raw"])]
        dice: bool,
        /// Generated secret length in bytes for `--random` (even 16..=128) or `--dice` (even 16..=64); default 32
        #[arg(long, value_parser = parse_slip39_gen_bytes, value_name = "N")]
        bytes: Option<usize>,
        /// Read the secret from this file instead of prompting / stdin
        #[arg(long = "in", value_name = "FILE")]
        input: Option<PathBuf>,
        /// Treat the input (stdin or `--in FILE`) as exact raw bytes instead
        /// of hex, base64(url) or a typed `sidecar` key
        #[arg(long)]
        raw: bool,
        /// Write the share line(s) here instead of stdout (created 0600;
        /// refuses to overwrite an existing file)
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Combine SLIP-39 word shares back into the secret (hex by default)
    #[command(
        after_help = "Prompts `share 1:`, `share 2:`, ... with echo off (or reads one share per line\n\
        when piped) until the set's threshold is reached. Words may be shortened to their unique\n\
        4-letter prefix, in any case.\n\n\
        Examples:\n  \
        sidecar slip39 combine -o seed.hex\n  \
        sidecar slip39 combine --b64"
    )]
    #[command(override_usage = "sidecar slip39 combine [OPTIONS]")]
    Combine {
        /// Prompt for the shares' SLIP-39 passphrase (NFKD printable ASCII)
        #[arg(long)]
        passphrase: bool,
        /// Require the recovered secret's 4-hex-digit check value to equal XXXX (catches a wrong passphrase)
        #[arg(long, value_parser = parse_check_hex, value_name = "XXXX")]
        check: Option<String>,
        /// Output base64url (no padding) instead of lowercase hex
        #[arg(long, conflicts_with = "binary")]
        b64: bool,
        /// Output the raw secret bytes (not to a terminal)
        #[arg(long)]
        binary: bool,
        /// Write the recovered secret here instead of stdout (created 0600;
        /// refuses to overwrite an existing file)
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum PolyseedCmd {
    /// Encode (or `--random` generate) a Polyseed record into a 16-word phrase
    #[command(
        override_usage = "sidecar polyseed encode [OPTIONS]",
        after_help = "Accepted input (prompted, piped, or --in FILE):\n  \
            typed poly:BIRTHDAY:FEATURES:SECRET (optionally NAME=...; unencrypted or encrypted)\n  \
            16-word Monero phrase in any supported language (unencrypted, or encrypted without --passphrase)\n  \
            32-byte polyseed_store as hex/base64/base64url (or raw with --raw)\n  \
            bare 19-byte secret as hex/base64/base64url (or raw with --raw);\n  \
            nonzero top two bits of byte 18 are cleared with a warning\n  \
            --random generates a fresh secret instead of reading input\n  \
            --dice hashes 60 or more six-sided-dice rolls into a secret\n  \
            --slip21 PATH derives a secret via SLIP-0021 (`.../poly/<B>/<F>` full path,\n  \
            or prefix expanded to `<PATH>/poly/<birthday>/<features>` via --birthday/--features)\n\n\
            Phrase, typed, storage, and `.../poly/<B>/<F>` --slip21 inputs carry their own\n\
            birthday/features; --birthday/--features apply only to bare secrets, non-poly\n\
            --slip21 prefixes, --random and --dice.\n\
            Bare 19-byte secrets and non-poly --slip21 prefixes require --birthday WHEN;\n\
            --random and --dice default to --birthday now."
    )]
    Encode {
        /// Coin flag (monero/xmr, aeon, wownero, beldex, or 0..2047)
        #[arg(long, default_value = "monero", value_parser = sidecar::polyseed::Coin::parse)]
        coin: sidecar::polyseed::Coin,
        /// Mnemonic language (English/en, jp/ja, ko, es, fr, it, cs, pt, zh_s, zh_t)
        #[arg(long, default_value = "english", value_parser = sidecar::polyseed::Language::parse)]
        language: sidecar::polyseed::Language,
        /// Birthday (`now`, `YYYY-MM`, `YYYY-MM-DD` or `index:N`; required for bare 19 B and --slip21 prefixes, default now for --random/--dice)
        #[arg(long, value_name = "WHEN")]
        birthday: Option<String>,
        /// Bare/derived entropy: user feature bits, 0..7 (default 0)
        #[arg(long, value_parser = parse_poly_features, value_name = "N")]
        features: Option<u8>,
        /// Encrypt the phrase with a prompted Polyseed passphrase (typed twice)
        #[arg(long)]
        passphrase: bool,
        /// Derive via SLIP-0021 (`.../poly/<B>/<F>`, or prefix (incl. bare `m`/`.` or trailing `//m`) expanded with `--birthday`/`--features`)
        #[arg(long, value_parser = sidecar::slip21::Path::parse_prefix, value_name = "PATH", conflicts_with_all = ["random", "dice"])]
        slip21: Option<sidecar::slip21::Path>,
        /// Generate a fresh random 150-bit Polyseed secret (no stdin / --in)
        #[arg(long, conflicts_with_all = ["input", "raw"])]
        random: bool,
        /// Hash 60 or more dice rolls (digits 1-6, whitespace ignored) into a secret
        #[arg(long, conflicts_with_all = ["random", "input", "raw"])]
        dice: bool,
        /// Read the secret from this file instead of prompting / stdin
        #[arg(long = "in", value_name = "FILE")]
        input: Option<PathBuf>,
        /// Treat input as raw bytes (19-byte secret, or 32-byte Polyseed storage)
        #[arg(long)]
        raw: bool,
        /// Write the phrase here instead of stdout (created 0600; refuses to overwrite)
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Decode a 16-word Polyseed phrase to a typed poly record, derived key, storage or raw entropy
    #[command(
        override_usage = "sidecar polyseed decode [OPTIONS]",
        after_help = "--no-decrypt preserves an encrypted payload for self-describing output\n\
                      (poly, storage or storage-binary); derived keys/addresses and bare 19-byte\n\
                      formats (hex, b64, binary) require decryption.\n\
                      hex, b64 and binary contain only the 19-byte secret: without separately\n\
                      knowing its birthday and features, they are not enough to recover the phrase."
    )]
    Decode {
        /// Coin flag (monero/xmr, aeon, wownero, beldex, or 0..2047)
        #[arg(long, default_value = "monero", value_parser = sidecar::polyseed::Coin::parse)]
        coin: sidecar::polyseed::Coin,
        /// Explicit mnemonic language if automatic detection is ambiguous (e.g. es, fr, zh_s)
        #[arg(long, value_parser = sidecar::polyseed::Language::parse)]
        language: Option<sidecar::polyseed::Language>,
        /// Decrypt a passphrase-protected phrase (prompted)
        #[arg(long)]
        passphrase: bool,
        /// Preserve an encrypted payload without decrypting (poly/storage/storage-binary only)
        #[arg(long, conflicts_with_all = ["passphrase", "check"])]
        no_decrypt: bool,
        /// Require the unencrypted secret's 4-hex-digit check value to equal XXXX (catches a wrong passphrase)
        #[arg(long, value_parser = parse_check_hex, value_name = "XXXX")]
        check: Option<String>,
        /// Output format: poly (typed record), key (32 B polyseed_keygen hex),
        /// spendkey (private spend key), viewkey (Monero private view key),
        /// address (Monero mainnet), storage (32 B polyseed_store base64url),
        /// storage-binary, hex, b64 or binary
        #[arg(long, value_enum, default_value = "poly")]
        format: PolyFormat,
        /// With `--format address`: Monero `(major,minor)` account/subaddress index (default `0,0`)
        #[arg(long, value_parser = parse_subaddr_index, value_name = "X,Y")]
        index: Option<(u32, u32)>,
        /// Write the secret here instead of stdout (created 0600; refuses to overwrite)
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum PolyFormat {
    Poly,
    Key,
    Spendkey,
    Viewkey,
    Address,
    Storage,
    StorageBinary,
    Hex,
    B64,
    Binary,
}

#[derive(Clone, Copy)]
struct PolyMeta {
    birthday: u16,
    features: u8,
}

#[derive(Clone)]
struct Slip39Split {
    gt: u8,
    groups: Vec<(u8, u8)>,
}

fn parse_subaddr_index(s: &str) -> Result<(u32, u32), String> {
    let bad = || format!("expected X,Y (major,minor u32 indices, e.g. 0,0 or 0,1; got '{s}')");
    let (x, y) = s
        .split_once(',')
        .or_else(|| s.split_once('/'))
        .ok_or_else(bad)?;
    let major = sidecar::keys::decimal(x.as_bytes()).ok_or_else(bad)?;
    let minor = sidecar::keys::decimal(y.as_bytes()).ok_or_else(bad)?;
    Ok((major, minor))
}

fn parse_check_hex(s: &str) -> Result<String, String> {
    if s.len() == 4 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(s.to_ascii_lowercase())
    } else {
        Err("check value must be 4 hex digits (e.g. a1b2)".into())
    }
}

fn parse_slip39_gen_bytes(s: &str) -> Result<usize, String> {
    sidecar::keys::decimal(s.as_bytes())
        .map(|n| n as usize)
        .filter(|n| {
            (sidecar::slip39::SECRET_LEN..=sidecar::slip39::MAX_SECRET_LEN).contains(n)
                && n.is_multiple_of(2)
        })
        .ok_or_else(|| {
            format!(
                "SLIP-39 --bytes must be an even integer in {}..={} (no leading zeros)",
                sidecar::slip39::SECRET_LEN,
                sidecar::slip39::MAX_SECRET_LEN
            )
        })
}

fn parse_slip21_bytes(s: &str) -> Result<usize, String> {
    sidecar::keys::decimal(s.as_bytes())
        .map(|n| n as usize)
        .filter(|n| (sidecar::slip21::MIN_DERIVED_BYTES..=sidecar::slip21::KEY_LEN).contains(n))
        .ok_or_else(|| {
            format!(
                "SLIP-0021 output length must be {}..={} bytes (no leading zeros)",
                sidecar::slip21::MIN_DERIVED_BYTES,
                sidecar::slip21::KEY_LEN
            )
        })
}

fn parse_poly_features(s: &str) -> Result<u8, String> {
    sidecar::keys::decimal(s.as_bytes())
        .filter(|&f| f <= 7)
        .map(|f| f as u8)
        .ok_or_else(|| "Polyseed features must be 0..7 (no leading zeros)".into())
}

fn parse_poly_birthday(s: &str) -> Result<u16, String> {
    if let Some(i) = s.strip_prefix("index:") {
        return sidecar::keys::decimal(i.as_bytes())
            .filter(|&i| i <= 1023)
            .map(|i| i as u16)
            .ok_or_else(|| "Polyseed birthday index must be 0..1023 (no leading zeros)".into());
    }
    let bad = || "Polyseed birthday must be YYYY-MM, YYYY-MM-DD or index:N".to_owned();
    let mut p = s.split('-');
    match (p.next(), p.next(), p.next(), p.next()) {
        (Some(y), Some(m), None, None) => {
            let y = y.parse::<i32>().map_err(|_| bad())?;
            let m = m.parse::<u32>().map_err(|_| bad())?;
            sidecar::polyseed::birthday_from_month(y, m)
        }
        (Some(y), Some(m), Some(d), None) => {
            let y = y.parse::<i32>().map_err(|_| bad())?;
            let m = m.parse::<u32>().map_err(|_| bad())?;
            let d = d.parse::<u32>().map_err(|_| bad())?;
            sidecar::polyseed::birthday_from_date(y, m, d)
        }
        _ => Err(bad()),
    }
}

/// `slip39 split --split`: `T/N` for one group, or `GT:T/N,T/N,...` for
/// 2..=16 groups. Single-group `1/N` with `N > 1` is refused because it
/// copies the secret; within multiple groups it usefully replicates only
/// that group's share.
fn parse_slip39_split(s: &str) -> Result<Slip39Split, String> {
    let bad = || {
        format!(
            "expected T/N (1/1 or 2 <= T <= N <= 16) or GT:T/N,T/N,... \
             (1 <= GT <= groups <= 16, at least 2 groups, 1 <= T <= N <= 16), \
             e.g. 2/3 or 2:2/3,1/2,2/5 (got '{s}')"
        )
    };
    let (multi, gt, specs) = match s.split_once(':') {
        Some((gt, specs)) => (true, gt.parse().map_err(|_| bad())?, specs),
        None => (false, 1, s),
    };
    let mut groups = Vec::new();
    for spec in specs.split(',') {
        let (t, n) = spec.split_once('/').ok_or_else(bad)?;
        let (t, n): (u8, u8) = (t.parse().map_err(|_| bad())?, n.parse().map_err(|_| bad())?);
        if t > n || n > 16 || t == 0 {
            return Err(bad());
        }
        groups.push((t, n));
    }
    if groups.is_empty()
        || groups.len() > 16
        || (multi && groups.len() < 2)
        || (!multi && groups.len() != 1)
        || gt == 0
        || usize::from(gt) > groups.len()
        || (groups.len() == 1 && groups[0].0 == 1 && groups[0].1 > 1)
    {
        return Err(bad());
    }
    Ok(Slip39Split { gt, groups })
}

/// Longest accepted input line (TTY and piped). Both buffers are
/// pre-sized to this so they never reallocate (a realloc frees an
/// unwiped copy of the secret). Well above any encoded secret, share
/// line, passphrase or dice roll sequence, so oversized inputs are
/// rejected cleanly by the command's length check.
const MAX_LINE: usize = 132 * 1024;

/// Termination signal caught while a prompt was reading (0 = none).
static PROMPT_SIGNAL: AtomicI32 = AtomicI32::new(0);

/// Signals that would otherwise kill the process mid-prompt: with the
/// terminal in raw no-echo mode (left that way for the shell) and
/// before any secret buffer is wiped.
const PROMPT_SIGNALS: [libc::c_int; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];

extern "C" fn on_prompt_signal(sig: libc::c_int) {
    PROMPT_SIGNAL.store(sig, Ordering::SeqCst); // async-signal-safe
}

/// Job-control signals caught while a TERMINAL prompt has echo off.
/// Left alone, a stop (`kill -TSTP`) froze sidecar with echo off; the
/// shell then restored ITS terminal settings, and after `fg` the rest
/// of the passphrase was echoed in clear. Caught, a stop request puts
/// the terminal back and then stops for real; any continue (also after
/// an uncatchable SIGSTOP) turns echo off again before reading on.
const JOB_SIGNALS: [libc::c_int; 2] = [libc::SIGTSTP, libc::SIGCONT];

/// Pending job-control events of the current terminal prompt.
static JOB_EVENT: AtomicI32 = AtomicI32::new(0);
const JOB_STOP: i32 = 1;
const JOB_CONT: i32 = 2;

extern "C" fn on_job_signal(sig: libc::c_int) {
    let bit = if sig == libc::SIGTSTP {
        JOB_STOP
    } else {
        JOB_CONT
    };
    JOB_EVENT.fetch_or(bit, Ordering::SeqCst); // lock-free: async-signal-safe
}

/// While a prompt reads stdin, PROMPT_SIGNALS are caught (recorded in
/// PROMPT_SIGNAL) instead of killing the process, and blocked except
/// inside `read_byte`'s pselect, so a signal can never slip in between
/// the flag check and a blocking read. The prompt then fails with
/// `Interrupted` and unwinds normally: the terminal is restored and
/// every secret dropped (wiped); `main` finally re-raises the signal.
/// Signals the parent set to SIG_IGN (`nohup`) stay ignored.
///
/// With `job` (terminal prompts), JOB_SIGNALS are handled the same way
/// (recorded in JOB_EVENT; `read_byte` reports them as `Input::Job`).
struct SignalGuard {
    old_mask: libc::sigset_t,
    /// mask for pselect: `old_mask` with the caught signals unblocked
    wait_mask: libc::sigset_t,
    old_actions: [Option<(libc::c_int, libc::sigaction)>; PROMPT_SIGNALS.len() + JOB_SIGNALS.len()],
    job: bool,
}

impl SignalGuard {
    fn new(job: bool) -> std::io::Result<Self> {
        let job_sigs: &[libc::c_int] = if job { &JOB_SIGNALS } else { &[] };
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            for &s in PROMPT_SIGNALS.iter().chain(job_sigs) {
                libc::sigaddset(&mut set, s);
            }
            let mut old_mask: libc::sigset_t = std::mem::zeroed();
            let rc = libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old_mask);
            if rc != 0 {
                return Err(std::io::Error::from_raw_os_error(rc));
            }
            // blocked, no handler of ours yet: nothing can set it now
            JOB_EVENT.store(0, Ordering::SeqCst);
            let mut guard = SignalGuard {
                old_mask,
                wait_mask: old_mask,
                old_actions: [None; PROMPT_SIGNALS.len() + JOB_SIGNALS.len()],
                job,
            };
            let mut sa: libc::sigaction = std::mem::zeroed();
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0; // no SA_RESTART: pselect must return EINTR
            for (i, &s) in PROMPT_SIGNALS.iter().chain(job_sigs).enumerate() {
                let mut old: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(s, std::ptr::null(), &mut old) != 0 {
                    return Err(std::io::Error::last_os_error()); // guard drop restores
                }
                // SIGCONT resumes a stopped process whatever its action;
                // only our handler is needed to notice it
                if old.sa_sigaction == libc::SIG_IGN && s != libc::SIGCONT {
                    continue;
                }
                sa.sa_sigaction = if PROMPT_SIGNALS.contains(&s) {
                    on_prompt_signal as extern "C" fn(libc::c_int) as libc::sighandler_t
                } else {
                    on_job_signal as extern "C" fn(libc::c_int) as libc::sighandler_t
                };
                if libc::sigaction(s, &sa, std::ptr::null_mut()) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                guard.old_actions[i] = Some((s, old));
                libc::sigdelset(&mut guard.wait_mask, s);
            }
            Ok(guard)
        }
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        unsafe {
            // unblock FIRST, while our handler is still installed: a
            // signal that arrived after the last pselect is recorded (and
            // checked by the caller), not fatal here
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.old_mask, std::ptr::null_mut());
            for (s, old) in self.old_actions.iter().flatten() {
                libc::sigaction(*s, old, std::ptr::null_mut());
            }
        }
    }
}

fn interrupted() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Interrupted, "interrupted")
}

/// What `read_byte` got.
enum Input {
    Byte(u8),
    Eof,
    /// a job-control signal arrived (see JOB_EVENT); only with `sig.job`
    Job,
}

/// One byte from `fd` (`0 <= fd < FD_SETSIZE`). Waits in `pselect`
/// (portable across Linux, macOS and BSDs) with the caught signals
/// unblocked atomically so none can be missed, and reads with them
/// blocked; a caught termination signal fails with `Interrupted`.
fn read_byte(fd: libc::c_int, sig: &SignalGuard) -> std::io::Result<Input> {
    use std::io::{Error as E, ErrorKind as K};
    if fd < 0 || (fd as usize) >= libc::FD_SETSIZE {
        return Err(E::new(K::InvalidInput, "fd out of range for pselect"));
    }
    loop {
        if PROMPT_SIGNAL.load(Ordering::SeqCst) != 0 {
            return Err(interrupted());
        }
        if sig.job && JOB_EVENT.load(Ordering::SeqCst) != 0 {
            return Ok(Input::Job);
        }
        let rc = unsafe {
            let mut rfds: libc::fd_set = std::mem::zeroed();
            libc::FD_ZERO(&mut rfds);
            libc::FD_SET(fd, &mut rfds);
            libc::pselect(
                fd + 1,
                &mut rfds,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &sig.wait_mask,
            )
        };
        if rc < 0 {
            let e = E::last_os_error();
            if e.kind() == K::Interrupted {
                continue; // flag checked at the top
            }
            return Err(e);
        }
        let mut b = 0u8;
        let n = unsafe { libc::read(fd, (&mut b as *mut u8).cast(), 1) };
        if n < 0 {
            let e = E::last_os_error();
            if matches!(e.kind(), K::Interrupted | K::WouldBlock) {
                continue;
            }
            return Err(e);
        }
        return Ok(if n == 1 { Input::Byte(b) } else { Input::Eof });
    }
}

/// tcsetattr, retried if a signal interrupts it.
fn set_termios(fd: libc::c_int, t: &libc::termios) -> std::io::Result<()> {
    loop {
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, t) } == 0 {
            return Ok(());
        }
        let e = std::io::Error::last_os_error();
        if e.kind() != std::io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Stop the process the way SIGTSTP would have (the shell sees a
/// normal stop); returns once continued. Caller holds a job
/// `SignalGuard` and has already restored the terminal.
fn stop_self() {
    unsafe {
        let mut dfl: libc::sigaction = std::mem::zeroed();
        dfl.sa_sigaction = libc::SIG_DFL;
        libc::sigemptyset(&mut dfl.sa_mask);
        let mut ours: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGTSTP, &dfl, &mut ours);
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTSTP);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::raise(libc::SIGTSTP); // stopped here until SIGCONT
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        libc::sigaction(libc::SIGTSTP, &ours, std::ptr::null_mut());
    }
}

/// Discard a pending (blocked) SIGCONT and its JOB_EVENT bit: the
/// caller just (re)applied the prompt's terminal mode, which is all a
/// continue asks for. Without this, the SIGCONT that ended a stop
/// inside tcsetattr (SIGTTOU, started in the background) or inside
/// `stop_self` would be delivered at the next `pselect` and redo it.
///
/// Uses `pthread_sigmask` unblock/reblock (with `on_job_signal` already
/// installed by `SignalGuard`) rather than `sigtimedwait`, which is not
/// available on macOS or OpenBSD.
fn consume_cont() {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGCONT);
        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
    JOB_EVENT.fetch_and(!JOB_CONT, Ordering::SeqCst);
}

/// Restores the saved terminal settings on every exit path (return,
/// `?`, panic unwind).
struct TermRestore(libc::termios);
impl Drop for TermRestore {
    fn drop(&mut self) {
        unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.0) };
    }
}

/// Read one line from the terminal on stdin with echo off, BYTE-EXACT
/// like the piped path: every byte typed is kept (TAB included) except
/// the few editing keys below, so whatever can be piped can be typed
/// and vice versa. (rpassword silently DROPPED all control characters,
/// TAB included: a pasted "user<TAB>pass" became "userpass" and the
/// repeat-confirmation could not notice.)
///
/// Non-canonical mode: the kernel's canonical line buffer silently
/// truncates lines at 4 KiB. ISIG is off, so
/// ^C/^\ arrive as bytes and abort via a normal return (the guard
/// restores the terminal). Signals from elsewhere (kill, hangup) are
/// caught by `SignalGuard` and abort the same way.
///   Enter (CR/LF) ends the line · BS/DEL erase one character ·
///   ^U clears the line · ^C, ^\ abort · ^D on an empty line = EOF.
/// Anything else (escape sequences from arrow keys, other control
/// bytes) is kept verbatim; `check_typable` refuses it in NEW secrets.
///
/// `prompt` is printed only AFTER echo is off: printed first, a quick
/// typist (or a paste fired at the prompt) could beat the tcsetattr and
/// have the start of the secret echoed. TCSANOW, not TCSAFLUSH: input
/// already queued (a multi-line paste) is kept.
///
/// Job control: a stop request (SIGTSTP from `kill`; ^Z is a plain
/// byte here) restores the terminal, then stops. On every continue
/// (also after an uncatchable SIGSTOP, when the shell has meanwhile
/// restored its own echoing settings) echo goes off again BEFORE
/// another byte is read, what was typed so far is discarded and the
/// prompt is shown again. Resumed in the background, re-applying the
/// mode stops sidecar with SIGTTOU until `fg`, as at startup.
fn read_tty_line(prompt: &str) -> std::io::Result<Zeroizing<String>> {
    use std::io::{Error as E, ErrorKind as K};
    let fd = libc::STDIN_FILENO;
    // before raw mode: no signal may hit while echo is off
    let sig = SignalGuard::new(true)?;
    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
        return Err(E::last_os_error());
    }
    let mut raw = orig;
    raw.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG | libc::IEXTEN);
    raw.c_cc[libc::VMIN] = 1;
    raw.c_cc[libc::VTIME] = 0;
    set_termios(fd, &raw)?;
    consume_cont(); // started in the background: SIGTTOU stop, then `fg`
    let guard = TermRestore(orig);
    eprint!("{prompt}");
    std::io::stderr().flush()?;

    let mut buf = Zeroizing::new(Vec::<u8>::with_capacity(MAX_LINE));
    let mut overflow = false;
    let end = loop {
        let b = match read_byte(fd, &sig) {
            Ok(Input::Byte(b)) => b,
            Err(e) => break Err(e),
            Ok(Input::Job) => {
                let ev = JOB_EVENT.swap(0, Ordering::SeqCst);
                if ev & JOB_STOP != 0 {
                    // leave the terminal as the shell expects it
                    if let Err(e) = set_termios(fd, &orig) {
                        break Err(e);
                    }
                    stop_self();
                }
                // continued: echo off again before reading on
                if let Err(e) = set_termios(fd, &raw) {
                    break Err(e);
                }
                consume_cont();
                buf.clear(); // stale bytes are wiped on drop
                overflow = false;
                // after our own stop the shell's output ends the line;
                // after a bare continue the cursor may follow the prompt
                let nl = if ev & JOB_STOP != 0 { "" } else { "\n" };
                eprint!("{nl}{prompt}");
                if let Err(e) = std::io::stderr().flush() {
                    break Err(e);
                }
                continue;
            }
            Ok(Input::Eof) => {
                // terminal hung up
                break if buf.is_empty() && !overflow {
                    Err(E::new(K::UnexpectedEof, "unexpected end of input"))
                } else {
                    Ok(())
                };
            }
        };
        match b {
            b'\r' | b'\n' => break Ok(()),
            0x7f | 0x08 => {
                // erase one whole UTF-8 character (continuation bytes first)
                while let Some(c) = buf.pop() {
                    if c & 0xC0 != 0x80 {
                        break;
                    }
                }
            }
            0x15 => buf.clear(), // ^U (stale bytes are wiped on drop)
            0x03 | 0x1c => break Err(interrupted()),
            0x04 if buf.is_empty() => {
                break Err(E::new(K::UnexpectedEof, "unexpected end of input"))
            }
            _ if buf.len() == MAX_LINE => overflow = true, // drain to Enter
            _ => buf.push(b),
        }
    };
    drop(guard);
    drop(sig);
    // a stop request that came after the last byte: act on it now that
    // the terminal is restored (our handler is gone; default action)
    if JOB_EVENT.swap(0, Ordering::SeqCst) & JOB_STOP != 0 {
        unsafe { libc::raise(libc::SIGTSTP) };
    }
    eprintln!(); // the Enter was not echoed
    end?;
    if PROMPT_SIGNAL.load(Ordering::SeqCst) != 0 {
        return Err(interrupted()); // arrived after the last byte
    }
    debug_assert_eq!(buf.capacity(), MAX_LINE);
    if overflow {
        return Err(E::new(
            K::InvalidInput,
            format!("input longer than {MAX_LINE} bytes"),
        ));
    }
    if std::str::from_utf8(&buf).is_err() {
        return Err(E::new(K::InvalidData, "input is not valid UTF-8"));
    }
    // moves the buffer (no copy); `buf` keeps an empty Vec
    let s = String::from_utf8(std::mem::take(&mut *buf)).expect("validated above");
    Ok(Zeroizing::new(s))
}

/// Read one line from a NON-terminal stdin (pipe, file), byte by byte
/// with read(2) on fd 0, straight into a pre-sized zeroizing buffer.
/// Deliberately NOT `std::io::stdin()`: its process-global 8 KiB
/// BufReader would keep piped secrets (and read-ahead of later lines)
/// for the life of the process, unwiped and unreachable. One syscall
/// per byte reads nothing past the newline, so the next prompt sees
/// the rest of the stream intact.
/// Line ending: LF; trailing CRs are dropped (CRLF input). A final
/// line without LF is accepted; EOF before any byte is an error.
fn read_piped_line() -> std::io::Result<Zeroizing<String>> {
    use std::io::{Error as E, ErrorKind as K};
    let mut buf = Zeroizing::new(Vec::<u8>::with_capacity(MAX_LINE));
    let mut got_any = false;
    let mut overflow = false;
    // a signal while waiting on a slow pipe unwinds (wiping) too
    let sig = SignalGuard::new(false)?;
    loop {
        let b = match read_byte(libc::STDIN_FILENO, &sig)? {
            Input::Byte(b) => b,
            Input::Job => unreachable!("no job-control signals without a terminal"),
            Input::Eof if !got_any => {
                // EOF — refuse rather than spin on empty input
                return Err(E::new(K::UnexpectedEof, "unexpected end of input"));
            }
            Input::Eof => break,
        };
        got_any = true;
        match b {
            b'\n' => break,
            _ if buf.len() == MAX_LINE => overflow = true, // drain to LF
            _ => buf.push(b),
        }
    }
    drop(sig);
    if PROMPT_SIGNAL.load(Ordering::SeqCst) != 0 {
        return Err(interrupted());
    }
    debug_assert_eq!(buf.capacity(), MAX_LINE);
    if overflow {
        return Err(E::new(
            K::InvalidInput,
            format!("input longer than {MAX_LINE} bytes"),
        ));
    }
    while buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if std::str::from_utf8(&buf).is_err() {
        return Err(E::new(K::InvalidData, "input is not valid UTF-8"));
    }
    // moves the buffer (no copy); `buf` keeps an empty Vec
    let s = String::from_utf8(std::mem::take(&mut *buf)).expect("validated above");
    Ok(Zeroizing::new(s))
}

/// Prompt with echo disabled when a TTY is available; fall back to
/// one raw stdin line when piped (scripting/tests — beware: piped
/// secrets may land in logs of the *sender* process). Both paths
/// return the line byte-exact, minus the line ending, in a buffer that
/// never reallocates and is wiped on drop.
fn prompt_secret(prompt: &str) -> std::io::Result<Zeroizing<String>> {
    if stdin_tty() {
        return read_tty_line(prompt);
    }
    read_piped_line()
}

fn stdin_tty() -> bool {
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
}

/// Bad interactive answer: on a TTY say so and let the caller re-prompt;
/// on piped input fail (re-prompting a pipe would consume the next
/// line and misalign every later answer).
fn retry_or_fail(tty: bool, msg: &str) -> std::io::Result<()> {
    if tty {
        eprintln!("{msg}; try again");
        Ok(())
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            msg.to_owned(),
        ))
    }
}

/// Every NEW secret or passphrase must be re-enterable byte-exact at
/// a terminal later, by any input path: no control characters except
/// TAB. BS/DEL/^U/^C/^D are editing keys on a TTY and literal bytes in
/// a pipe, and escape sequences (arrow keys) are invisible. New
/// passphrases must also be non-empty. Existing passphrases during
/// recovery are NOT checked here so inputs created by other tools stay
/// recoverable.
fn check_typable(s: &str, kind: &str) -> Result<(), String> {
    if kind == "passphrase" && s.is_empty() {
        return Err("passphrase must not be empty".into());
    }
    if let Some(c) = s.chars().find(|&c| c.is_control() && c != '\t') {
        return Err(format!(
            "{kind} contains control character U+{:04X} (arrow key or escape \
             sequence?); only TAB is allowed",
            c as u32,
        ));
    }
    Ok(())
}

/// Echo-off entry, typed twice (the only confirmation that works
/// without showing the secret). Content (`check_typable`) and, with
/// `max`, size are checked right after the FIRST entry — before the
/// repeat prompt.
fn prompt_confirmed(
    label: &str,
    max: Option<usize>,
    kind: &str,
) -> std::io::Result<Zeroizing<String>> {
    let tty = stdin_tty();
    loop {
        let a = prompt_secret(&format!("{label}: "))?;
        let bad = check_typable(&a, kind)
            .and_then(|_| max.map_or(Ok(()), |m| check_size(a.as_bytes(), m)));
        if let Err(e) = bad {
            retry_or_fail(tty, &e)?;
            continue;
        }
        let b = prompt_secret(&format!("{label} (repeat): "))?;
        if *a == *b {
            return Ok(a); // a and b are zeroized on drop
        }
        retry_or_fail(tty, &format!("{kind}s do not match"))?;
    }
}

/// NFKD-normalize into a pre-sized `Zeroizing` buffer (NFKD's largest
/// UTF-8 expansion is 11x, U+FDFA; 18x + 4 never reallocates an unwiped
/// passphrase prefix) and enforce SLIP-39's printable-ASCII rule (`0x20..=0x7e`).
fn slip39_nfkd(p: &str) -> Result<Zeroizing<String>, String> {
    let mut out = Zeroizing::new(String::with_capacity(p.len() * 18 + 4));
    let cap0 = out.capacity();
    for c in p.nfkd() {
        out.push(c);
    }
    debug_assert_eq!(out.capacity(), cap0, "nfkd buffer reallocated");
    if let Some(c) = out.chars().find(|&c| !(' '..='~').contains(&c)) {
        return Err(format!(
            "SLIP-39 passphrase must contain only printable ASCII (0x20..=0x7e) after NFKD \
             normalization (found U+{:04X})",
            c as u32
        ));
    }
    Ok(out)
}

fn prompt_slip39_passphrase(confirm: bool) -> std::io::Result<Zeroizing<String>> {
    let tty = stdin_tty();
    loop {
        if confirm {
            let a = prompt_secret("SLIP-39 passphrase: ")?;
            let out = match check_typable(&a, "passphrase").and_then(|_| slip39_nfkd(&a)) {
                Ok(out) => out,
                Err(e) => {
                    retry_or_fail(tty, &e)?;
                    continue;
                }
            };
            let b = prompt_secret("SLIP-39 passphrase (repeat): ")?;
            if *a == *b {
                return Ok(out);
            }
            retry_or_fail(tty, "passphrases do not match")?;
        } else {
            let p = prompt_secret("SLIP-39 passphrase: ")?;
            match slip39_nfkd(&p) {
                Ok(out) => return Ok(out),
                Err(e) => retry_or_fail(tty, &e)?,
            }
        }
    }
}

/// NFKD-normalize a Polyseed passphrase into a pre-sized `Zeroizing`
/// buffer (18x + 4 never reallocates) and enforce the C reference's
/// `POLYSEED_STR_SIZE` ceiling (`< 576` UTF-8 bytes after NFKD).
fn polyseed_nfkd(p: &str) -> Result<Zeroizing<String>, String> {
    let mut out = Zeroizing::new(String::with_capacity(p.len() * 18 + 4));
    let cap0 = out.capacity();
    for c in p.nfkd() {
        out.push(c);
    }
    debug_assert_eq!(out.capacity(), cap0, "nfkd buffer reallocated");
    if out.len() > sidecar::polyseed::MAX_PASSPHRASE_NFKD {
        return Err(format!(
            "Polyseed passphrase exceeds {} UTF-8 bytes after NFKD normalization",
            sidecar::polyseed::MAX_PASSPHRASE_NFKD
        ));
    }
    Ok(out)
}

fn prompt_polyseed_passphrase(confirm: bool) -> std::io::Result<Zeroizing<String>> {
    let tty = stdin_tty();
    loop {
        if confirm {
            let a = prompt_secret("Polyseed passphrase: ")?;
            let out = match check_typable(&a, "passphrase").and_then(|_| polyseed_nfkd(&a)) {
                Ok(out) => out,
                Err(e) => {
                    retry_or_fail(tty, &e)?;
                    continue;
                }
            };
            let b = prompt_secret("Polyseed passphrase (repeat): ")?;
            if *a == *b {
                return Ok(out);
            }
            retry_or_fail(tty, "passphrases do not match")?;
        } else {
            let p = prompt_secret("Polyseed passphrase: ")?;
            match polyseed_nfkd(&p) {
                Ok(out) => return Ok(out),
                Err(e) => retry_or_fail(tty, &e)?,
            }
        }
    }
}

fn check_size(pt: &[u8], max: usize) -> Result<(), String> {
    if pt.len() > max {
        Err(format!("{} bytes exceeds the {max}-byte limit", pt.len()))
    } else {
        Ok(())
    }
}

/// Read at most `max + 1` bytes (one more than allowed, so the caller
/// can tell "too big") into a buffer allocated ONCE and never grown: a
/// realloc would free the old copy unwiped.
fn read_secret_bounded(r: impl std::io::Read, max: usize) -> std::io::Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let mut buf = Zeroizing::new(Vec::with_capacity(max + 1));
    let cap0 = buf.capacity();
    let mut lim = r.take(max as u64 + 1);
    loop {
        let len = buf.len();
        if len == cap0 {
            break; // take() limit reached: max+1 bytes read
        }
        // read into the spare capacity of the pre-sized buffer only
        buf.resize(cap0, 0);
        match lim.read(&mut buf[len..]) {
            Ok(0) => {
                buf.truncate(len);
                break;
            }
            Ok(n) => buf.truncate(len + n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => buf.truncate(len),
            Err(e) => return Err(e),
        }
    }
    debug_assert_eq!(buf.capacity(), cap0);
    Ok(buf)
}

/// Write all of `data` to fd 1 with write(2), unbuffered. NOT
/// `std::io::stdout()`: its process-global LineWriter keeps a copy of
/// everything after the last newline (and of short writes) in a buffer
/// that is never wiped and lives until exit.
fn write_stdout_raw(data: &[u8]) -> std::io::Result<()> {
    let mut off = 0;
    while off < data.len() {
        let rest = &data[off..];
        let n = unsafe { libc::write(libc::STDOUT_FILENO, rest.as_ptr().cast(), rest.len()) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        off += n as usize;
    }
    Ok(())
}

/// Create `path` exclusively (O_CREAT|O_EXCL, mode 0600) and write `data`
/// durably. Never overwrites an existing file; a partially written file
/// is removed on error.
fn write_new_private(path: &Path, data: &[u8]) -> Result<(), Error> {
    create_private(path, data).map(drop)
}

/// `write_new_private`, returning the (still open) file.
fn create_private(path: &Path, data: &[u8]) -> Result<fs::File, Error> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| {
            Error::Msg(if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!("'{}' already exists; refusing to overwrite", path.display())
            } else {
                format!("cannot create '{}': {e}", path.display())
            })
        })?;
    if let Err(e) = f.write_all(data).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(path);
        return Err(Error::Msg(format!(
            "cannot write '{}': {e}",
            path.display()
        )));
    }
    Ok(f)
}

/// Early check (before any prompt) so the user doesn't type secrets only
/// to be refused at the end. Not a guarantee — `create_new` is.
fn refuse_existing(path: &Path) -> Result<(), Error> {
    if fs::symlink_metadata(path).is_ok() {
        return Err(Error::Msg(format!(
            "'{}' already exists; refusing to overwrite",
            path.display()
        )));
    }
    Ok(())
}

/// Refuse binary output to a terminal (before the prompt).
fn refuse_binary_tty(binary: bool, out: &Option<PathBuf>) -> Result<(), Error> {
    if binary && out.is_none() && unsafe { libc::isatty(libc::STDOUT_FILENO) } == 1 {
        return Err(Error::Code(
            "--binary: not writing binary to a terminal; pipe it or use -o FILE".into(),
            2,
        ));
    }
    Ok(())
}

enum Error {
    Msg(String),
    Lib(sidecar::Error),
    Io(std::io::Error),
    /// Message with a specific exit code (2 = command-line usage).
    Code(String, i32),
}

fn fail(e: Error) -> ! {
    let code = match e {
        Error::Msg(m) => {
            eprintln!("error: {m}");
            1
        }
        Error::Code(m, c) => {
            eprintln!("error: {m}");
            c
        }
        Error::Lib(e) => {
            eprintln!("error: {e}");
            1
        }
        Error::Io(e) if e.kind() == std::io::ErrorKind::Interrupted => {
            eprintln!("interrupted");
            match PROMPT_SIGNAL.load(Ordering::SeqCst) {
                0 => 130,
                sig => {
                    unsafe {
                        libc::signal(sig, libc::SIG_DFL);
                        let mut set: libc::sigset_t = std::mem::zeroed();
                        libc::sigemptyset(&mut set);
                        libc::sigaddset(&mut set, sig);
                        libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
                        libc::raise(sig);
                    }
                    128 + sig
                }
            }
        }
        Error::Io(e) => {
            eprintln!("error: {e}");
            1
        }
    };
    std::process::exit(code)
}

fn run() -> Result<i32, Error> {
    match Cli::parse().cmd {
        Cmd::Slip39(sc) => slip39_cmd(sc),
        Cmd::Slip21(args) => slip21_cmd(args),
        Cmd::Polyseed(sc) => polyseed_cmd(sc),
    }
}

/// Prompt SLIP-39 shares until a complete set is collected (`slip39 combine`),
/// then recover the raw master secret bytes.
fn collect_shares(with_passphrase: bool) -> Result<Zeroizing<Vec<u8>>, Error> {
    use sidecar::slip39::{Collector, Progress, Share};
    let tty = stdin_tty();
    let mut c = Collector::new();
    let mut n = 1;
    loop {
        let line = prompt_secret(&format!("share {n}: ")).map_err(Error::Io)?;
        let added = Share::parse(&line).and_then(|s| c.add(s));
        drop(line);
        match added {
            Err(m) => retry_or_fail(tty, &format!("share {n}: {m}")).map_err(Error::Io)?,
            Ok(Progress::Need(m)) => {
                eprintln!("{m}");
                n += 1;
            }
            Ok(Progress::Complete) => break,
        }
    }
    let sp = if with_passphrase {
        prompt_slip39_passphrase(false).map_err(Error::Io)?
    } else {
        Zeroizing::new(String::new())
    };
    c.finish(sp.as_bytes()).map_err(Error::Msg)
}

/// Standalone `sidecar slip39 split|combine` command handler.
fn slip39_cmd(sc: Slip39Cmd) -> Result<i32, Error> {
    use sidecar::slip39::{MAX_DICE_BYTES, MAX_SECRET_LEN as SLIP39_MAX_SECRET};
    match sc {
        Slip39Cmd::Split {
            split,
            passphrase,
            extendable,
            random,
            dice,
            bytes: gen_bytes,
            input,
            raw,
            out,
        } => {
            if let Some(p) = &out {
                refuse_existing(p)?;
            }
            if gen_bytes.is_some() && !random && !dice {
                return Err(Error::Code(
                    "--bytes applies only to --random or --dice".into(),
                    2,
                ));
            }
            let target_bytes = gen_bytes.unwrap_or(32);
            if dice && target_bytes > MAX_DICE_BYTES {
                return Err(Error::Code(
                    format!(
                        "--dice supports --bytes {}..={MAX_DICE_BYTES} (even); got {target_bytes}",
                        sidecar::slip39::SECRET_LEN
                    ),
                    2,
                ));
            }
            if raw && input.is_none() && stdin_tty() {
                return Err(Error::Code(
                    "--raw: not reading raw bytes from a terminal; pipe stdin or use --in FILE"
                        .into(),
                    2,
                ));
            }
            let check_len = |len: usize| -> Result<(), String> {
                if !(16..=SLIP39_MAX_SECRET).contains(&len) || !len.is_multiple_of(2) {
                    Err(format!(
                        "secret is {len} bytes; SLIP-39 requires an even length between 16 and {SLIP39_MAX_SECRET} bytes \
                         (e.g. 16, 32 or 64)"
                    ))
                } else {
                    Ok(())
                }
            };
            let secret: Zeroizing<Vec<u8>> = if dice {
                let min_rolls = sidecar::slip39::min_dice_rolls(target_bytes);
                let tty = stdin_tty();
                loop {
                    let rolls =
                        prompt_secret(&format!("SLIP-39 dice rolls ({min_rolls} or more): "))
                            .map_err(Error::Io)?;
                    let res = sidecar::slip39::secret_from_dice(&rolls, target_bytes);
                    drop(rolls);
                    match res {
                        Ok(b) => break b,
                        Err(m) => retry_or_fail(tty, &m).map_err(Error::Io)?,
                    }
                }
            } else if random {
                sidecar::random_bytes(target_bytes).map_err(Error::Lib)?
            } else if raw {
                let bytes = match &input {
                    Some(p) => {
                        let f = fs::File::open(p).map_err(|e| {
                            Error::Msg(format!("cannot read '{}': {e}", p.display()))
                        })?;
                        read_secret_bounded(&f, SLIP39_MAX_SECRET).map_err(|e| {
                            Error::Msg(format!("cannot read '{}': {e}", p.display()))
                        })?
                    }
                    None => {
                        use std::os::fd::FromRawFd;
                        let stdin = std::mem::ManuallyDrop::new(unsafe {
                            fs::File::from_raw_fd(libc::STDIN_FILENO)
                        });
                        read_secret_bounded(&*stdin, SLIP39_MAX_SECRET).map_err(Error::Io)?
                    }
                };
                if bytes.len() > SLIP39_MAX_SECRET {
                    return Err(Error::Msg(format!(
                        "secret exceeds {SLIP39_MAX_SECRET} bytes (SLIP-39 requires an even length in 16..={SLIP39_MAX_SECRET})"
                    )));
                }
                check_len(bytes.len()).map_err(Error::Msg)?;
                bytes
            } else if let Some(p) = &input {
                let f = fs::File::open(p)
                    .map_err(|e| Error::Msg(format!("cannot read '{}': {e}", p.display())))?;
                let raw_text = read_secret_bounded(&f, 4096)
                    .map_err(|e| Error::Msg(format!("cannot read '{}': {e}", p.display())))?;
                if raw_text.len() > 4096 {
                    return Err(Error::Msg(format!(
                        "'{}' is too large for an encoded secret",
                        p.display()
                    )));
                }
                let text = std::str::from_utf8(&raw_text).map_err(|_| {
                    Error::Msg(format!(
                        "'{}' is not UTF-8 (use --raw for binary files)",
                        p.display()
                    ))
                })?;
                let bytes = sidecar::keys::secret_bytes(text)
                    .map_err(|e| Error::Msg(format!("secret: {}", e.0)))?;
                check_len(bytes.len()).map_err(Error::Msg)?;
                bytes
            } else if stdin_tty() {
                let tty = true;
                loop {
                    let s = prompt_confirmed("secret", Some(4096), "secret").map_err(Error::Io)?;
                    match sidecar::keys::secret_bytes(&s)
                        .map_err(|e| e.0)
                        .and_then(|b| {
                            check_len(b.len())?;
                            Ok(b)
                        }) {
                        Ok(b) => break b,
                        Err(m) => retry_or_fail(tty, &format!("secret: {m}")).map_err(Error::Io)?,
                    }
                }
            } else {
                let line = read_piped_line().map_err(Error::Io)?;
                let bytes = sidecar::keys::secret_bytes(&line)
                    .map_err(|e| Error::Msg(format!("secret: {}", e.0)))?;
                check_len(bytes.len()).map_err(Error::Msg)?;
                bytes
            };

            let sp = if passphrase {
                prompt_slip39_passphrase(true).map_err(Error::Io)?
            } else {
                Zeroizing::new(String::new())
            };
            let check = sidecar::keys::slip39_check_bytes(&secret);
            let shares = sidecar::slip39::generate_groups(
                split.gt,
                &split.groups,
                &secret,
                sp.as_bytes(),
                extendable,
                sidecar::slip39::ITERATION_EXP,
            )
            .map_err(Error::Msg)?;
            drop(sp);
            let nwords = shares[0].split(' ').count();
            let len = secret.len();
            drop(secret);

            let cap: usize = shares.iter().map(|s| s.len() + 24).sum();
            let mut text = Zeroizing::new(String::with_capacity(cap));
            if split.groups == [(1, 1)] {
                text.push_str(&shares[0]);
                text.push('\n');
            } else if split.groups.len() == 1 {
                let n = split.groups[0].1;
                for (i, s) in shares.iter().enumerate() {
                    text.push_str(&format!("share {}/{n}: ", i + 1));
                    text.push_str(s);
                    text.push('\n');
                }
            } else {
                let mut at = 0;
                for (g, &(_, n)) in split.groups.iter().enumerate() {
                    for j in 0..n {
                        text.push_str(&format!("share g{} {}/{}: ", g + 1, j + 1, n));
                        text.push_str(&shares[at]);
                        text.push('\n');
                        at += 1;
                    }
                }
            }
            assert!(text.capacity() == cap);
            match &out {
                Some(p) => write_new_private(p, text.as_bytes())?,
                None => write_stdout_raw(text.as_bytes()).map_err(Error::Io)?,
            }
            let generated = random || dice;
            if split.groups == [(1, 1)] {
                eprintln!(
                    "{} {len} bytes ({} bits) as 1/1 SLIP-39 share ({nwords} words), check {check}",
                    if generated { "generated" } else { "encoded" },
                    len * 8
                );
            } else if split.groups.len() == 1 {
                let (t, n) = split.groups[0];
                eprintln!(
                    "{} {len} bytes ({} bits) into {t}/{n} SLIP-39 shares ({nwords} words each), check {check}",
                    if generated { "generated and split" } else { "split" },
                    len * 8
                );
            } else {
                eprintln!(
                    "{} {len} bytes ({} bits) into {} SLIP-39 shares in {} groups ({} of {} groups, {nwords} words each), check {check}",
                    if generated { "generated and split" } else { "split" },
                    len * 8,
                    shares.len(),
                    split.groups.len(),
                    split.gt,
                    split.groups.len(),
                );
            }
            Ok(0)
        }
        Slip39Cmd::Combine {
            passphrase,
            check: want_check,
            b64,
            binary,
            out,
        } => {
            if let Some(p) = &out {
                refuse_existing(p)?;
            }
            refuse_binary_tty(binary, &out)?;
            let ms = collect_shares(passphrase)?;
            let len = ms.len();
            let check = sidecar::keys::slip39_check_bytes(&ms);
            if let Some(want) = &want_check {
                if &check != want {
                    drop(ms);
                    return Err(Error::Msg(format!(
                        "check mismatch: recovered check {check}, expected {want} \
                         (wrong passphrase or wrong share set); nothing written"
                    )));
                }
            }
            let formatted: Zeroizing<Vec<u8>> = if binary {
                ms
            } else if b64 {
                sidecar::keys::base64url_encode(&ms)
            } else {
                let mut hex = sidecar::slip39::passphrase_from_master(&ms);
                drop(ms);
                Zeroizing::new(std::mem::take(&mut *hex).into_bytes())
            };
            match &out {
                Some(p) => write_new_private(p, &formatted)?,
                None => write_stdout_raw(&formatted).map_err(Error::Io)?,
            }
            eprintln!("\nrecovered {len} bytes ({} bits), check {check}", len * 8);
            Ok(0)
        }
    }
}

/// Read and validate SLIP-0021 input (`16..=128` B master seed when
/// `is_master`, or exact `32` B delegated chaining key when `!is_master`),
/// rejecting 32-byte Polyseed storage records and `poly`/`totp` typed keys.
fn read_slip21_input(
    input: Option<&Path>,
    raw: bool,
    path: &sidecar::slip21::Path,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    use sidecar::slip21::{KEY_LEN, MAX_MASTER_SEED, MIN_MASTER_SEED};
    let is_master = path.is_master();
    let label = if is_master {
        "master seed"
    } else {
        "chaining key"
    };
    let max_raw = if is_master { MAX_MASTER_SEED } else { KEY_LEN };
    let validate_bytes = |bytes: Zeroizing<Vec<u8>>| -> Result<Zeroizing<Vec<u8>>, String> {
        if is_master {
            if !(MIN_MASTER_SEED..=MAX_MASTER_SEED).contains(&bytes.len()) {
                return Err(format!(
                    "master seed is {} bytes; SLIP-0021 requires {MIN_MASTER_SEED}..={MAX_MASTER_SEED} bytes",
                    bytes.len()
                ));
            }
        } else if bytes.len() != KEY_LEN {
            return Err(format!(
                "chaining key is {} bytes; relative path '{}' requires a {KEY_LEN}-byte `--delegate` key \
                 (use 'm/...' instead of './...' for a master seed)",
                bytes.len(),
                path.canonical()
            ));
        }
        if bytes.len() == sidecar::polyseed::STORAGE_LEN
            && sidecar::polyseed::Polyseed::is_valid_storage(&bytes)
        {
            return Err(format!(
                "32-byte input is a Polyseed storage record, not a SLIP-0021 {label}"
            ));
        }
        Ok(bytes)
    };
    if raw {
        let bytes = match input {
            Some(p) => {
                let f = fs::File::open(p)
                    .map_err(|e| Error::Msg(format!("cannot read '{}': {e}", p.display())))?;
                read_secret_bounded(&f, max_raw)
                    .map_err(|e| Error::Msg(format!("cannot read '{}': {e}", p.display())))?
            }
            None => {
                use std::os::fd::FromRawFd;
                let stdin = std::mem::ManuallyDrop::new(unsafe {
                    fs::File::from_raw_fd(libc::STDIN_FILENO)
                });
                read_secret_bounded(&*stdin, max_raw).map_err(Error::Io)?
            }
        };
        if bytes.len() > max_raw {
            return Err(Error::Msg(if is_master {
                format!(
                    "master seed exceeds {MAX_MASTER_SEED} bytes (SLIP-0021 requires {MIN_MASTER_SEED}..={MAX_MASTER_SEED} bytes)"
                )
            } else {
                format!(
                    "chaining key exceeds {KEY_LEN} bytes (relative path '{}' requires {KEY_LEN} bytes; \
                     use 'm/...' instead of './...' for a master seed)",
                    path.canonical()
                )
            }));
        }
        validate_bytes(bytes).map_err(Error::Msg)
    } else if let Some(p) = input {
        let f = fs::File::open(p)
            .map_err(|e| Error::Msg(format!("cannot read '{}': {e}", p.display())))?;
        let raw_text = read_secret_bounded(&f, 4096)
            .map_err(|e| Error::Msg(format!("cannot read '{}': {e}", p.display())))?;
        if raw_text.len() > 4096 {
            return Err(Error::Msg(format!(
                "'{}' is too large for an encoded {label}",
                p.display()
            )));
        }
        let text = std::str::from_utf8(&raw_text).map_err(|_| {
            Error::Msg(format!(
                "'{}' is not UTF-8 (use --raw for binary files)",
                p.display()
            ))
        })?;
        let bytes = sidecar::keys::master_seed_bytes(text)
            .map_err(|e| Error::Msg(format!("{label}: {}", e.0)))?;
        drop(raw_text);
        validate_bytes(bytes).map_err(Error::Msg)
    } else if stdin_tty() {
        let prompt = format!("SLIP-0021 {label}: ");
        loop {
            let s = prompt_secret(&prompt).map_err(Error::Io)?;
            if let Err(m) = check_typable(&s, label).and_then(|_| check_size(s.as_bytes(), 4096)) {
                drop(s);
                retry_or_fail(true, &m).map_err(Error::Io)?;
                continue;
            }
            let parsed = sidecar::keys::master_seed_bytes(&s)
                .map_err(|e| format!("{label}: {}", e.0))
                .and_then(validate_bytes);
            drop(s);
            match parsed {
                Ok(b) => break Ok(b),
                Err(m) => retry_or_fail(true, &m).map_err(Error::Io)?,
            }
        }
    } else {
        let line = read_piped_line().map_err(Error::Io)?;
        let bytes = sidecar::keys::master_seed_bytes(&line)
            .map_err(|e| Error::Msg(format!("{label}: {}", e.0)))?;
        drop(line);
        validate_bytes(bytes).map_err(Error::Msg)
    }
}

/// Standalone `sidecar slip21` command handler.
fn slip21_cmd(args: Slip21Args) -> Result<i32, Error> {
    let Slip21Args {
        path,
        delegate,
        bytes,
        b64,
        binary,
        input,
        raw,
        out,
    } = args;
    let is_poly = path.poly_tail().is_some();
    if is_poly && (delegate || bytes.is_some() || b64 || binary) {
        return Err(Error::Code(
            "SLIP-0021 '.../poly/<birthday>/<features>' paths emit a typed `poly:...` record; \
             omit --delegate, --bytes, --b64, and --binary"
                .into(),
            2,
        ));
    }
    let out_len = bytes.unwrap_or(sidecar::slip21::KEY_LEN);
    if let Some(p) = &out {
        refuse_existing(p)?;
    }
    refuse_binary_tty(binary, &out)?;
    if raw && input.is_none() && stdin_tty() {
        return Err(Error::Code(
            "--raw: not reading raw bytes from a terminal; pipe stdin or use --in FILE".into(),
            2,
        ));
    }
    let seed = read_slip21_input(input.as_deref(), raw, &path)?;
    if is_poly {
        let p = sidecar::slip21::derive_polyseed(&seed, &path).map_err(Error::Msg)?;
        drop(seed);
        let check = sidecar::keys::check_bytes(p.secret());
        let (y, m, d, hh, mm) = p.birthday_utc();
        let (ym_y, ym_m) = p.birthday_month();
        let bday = p.birthday;
        let feat = p.features;
        let enc = sidecar::keys::encode(&sidecar::keys::Typed {
            noexport: false,
            key: sidecar::keys::Key::Poly(p),
        });
        let mut formatted = Zeroizing::new(Vec::with_capacity(enc.len() + 1));
        let cap0 = formatted.capacity();
        formatted.extend_from_slice(&enc);
        drop(enc);
        formatted.push(b'\n');
        debug_assert_eq!(formatted.capacity(), cap0, "slip21 poly output reallocated");
        match &out {
            Some(p) => write_new_private(p, &formatted)?,
            None => write_stdout_raw(&formatted).map_err(Error::Io)?,
        }
        drop(formatted);
        eprintln!(
            "derived Polyseed record via SLIP-0021 at {}, birthday index:{bday} / {ym_y:04}-{ym_m:02} (starts {y:04}-{m:02}-{d:02} {hh:02}:{mm:02} UTC), features {feat}, check {check}",
            path.canonical()
        );
        return Ok(0);
    }
    let full_key = if delegate {
        sidecar::slip21::derive_chain(&seed, &path)
    } else {
        sidecar::slip21::derive(&seed, &path)
    }
    .map_err(Error::Msg)?;
    drop(seed);
    let derived = &full_key[..out_len];
    let check = sidecar::keys::check_bytes(derived);
    let formatted: Zeroizing<Vec<u8>> = if binary {
        Zeroizing::new(derived.to_vec())
    } else if b64 {
        let enc = sidecar::keys::base64url_encode(derived);
        let mut b = Zeroizing::new(Vec::with_capacity(enc.len() + 1));
        let cap0 = b.capacity();
        b.extend_from_slice(&enc);
        drop(enc);
        b.push(b'\n');
        debug_assert_eq!(b.capacity(), cap0, "slip21 b64 output reallocated");
        b
    } else {
        let cap0 = out_len * 2 + 1;
        let mut b = Zeroizing::new(Vec::with_capacity(cap0));
        for &byte in derived {
            b.push(b"0123456789abcdef"[usize::from(byte >> 4)]);
            b.push(b"0123456789abcdef"[usize::from(byte & 15)]);
        }
        b.push(b'\n');
        debug_assert_eq!(b.capacity(), cap0, "slip21 hex output reallocated");
        b
    };
    drop(full_key);
    match &out {
        Some(p) => write_new_private(p, &formatted)?,
        None => write_stdout_raw(&formatted).map_err(Error::Io)?,
    }
    drop(formatted);
    if delegate {
        eprintln!(
            "derived {out_len}-byte ({} bits) SLIP-0021 chaining key at {}, check {check}",
            out_len * 8,
            path.canonical()
        );
    } else {
        eprintln!(
            "derived {out_len} bytes ({} bits) via SLIP-0021 at {}, check {check}",
            out_len * 8,
            path.canonical()
        );
    }
    Ok(0)
}

fn polyseed_metadata(birthday: Option<&str>, features: Option<u8>) -> Result<PolyMeta, Error> {
    let birthday = match birthday {
        Some(s) if s != "now" => parse_poly_birthday(s).map_err(Error::Msg)?,
        _ => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| Error::Msg(e.to_string()))?;
            sidecar::polyseed::birthday_from_time(now.as_secs()).map_err(Error::Msg)?
        }
    };
    Ok(PolyMeta {
        birthday,
        features: features.unwrap_or(0),
    })
}

/// Extract a typed `poly` record after an optional `[export ]NAME=` assignment.
fn polyseed_typed(input: &str) -> Result<Option<sidecar::polyseed::Polyseed>, String> {
    let Some((kind, val)) = sidecar::keys::strip_typed_env(input) else {
        return Ok(None);
    };
    if kind != sidecar::keys::Kind::Poly {
        return Err(format!(
            "polyseed encode: typed input is `{}` (expected `poly`)",
            kind.name()
        ));
    }
    match sidecar::keys::parse(val.as_bytes()).map_err(|e| e.0)?.key {
        sidecar::keys::Key::Poly(p) => Ok(Some(p)),
        _ => unreachable!(),
    }
}

const POLYSEED_TEXT_INPUT_HINT: &str =
    "Text input can also be a typed poly record or a 16-word Monero phrase (with --passphrase, --coin or --language)";

fn reject_double_encrypt(
    p: sidecar::polyseed::Polyseed,
    passphrase: bool,
) -> Result<sidecar::polyseed::Polyseed, Error> {
    if passphrase && p.is_encrypted() {
        return Err(Error::Code(
            "Polyseed input is already passphrase-encrypted; omit --passphrase \
             (or decrypt first with `sidecar polyseed decode --passphrase`)"
                .into(),
            2,
        ));
    }
    Ok(p)
}

/// Parse binary secret input (19-byte raw secret or 32-byte `polyseed_store`
/// blob) for `polyseed encode`.
fn parse_polyseed_encode_bytes(
    bytes: &[u8],
    birthday: Option<&str>,
    features: Option<u8>,
    passphrase: bool,
) -> Result<sidecar::polyseed::Polyseed, Error> {
    let explicit_meta = birthday.is_some() || features.is_some();
    if bytes.len() == sidecar::polyseed::STORAGE_LEN {
        if explicit_meta {
            return Err(Error::Code(
                "32-byte Polyseed storage input already has birthday/features; omit the overrides"
                    .into(),
                2,
            ));
        }
        let p = sidecar::polyseed::Polyseed::from_storage_any(bytes).map_err(Error::Msg)?;
        return reject_double_encrypt(p, passphrase);
    }
    if bytes.len() != sidecar::polyseed::SECRET_LEN {
        return Err(Error::Msg(format!(
            "Polyseed byte input must be {} bytes (bare secret) or {} bytes (Polyseed storage); got {} bytes\n{}",
            sidecar::polyseed::SECRET_LEN,
            sidecar::polyseed::STORAGE_LEN,
            bytes.len(),
            POLYSEED_TEXT_INPUT_HINT
        )));
    }
    if birthday.is_none() {
        return Err(Error::Code(
            "bare 19-byte Polyseed secret has no birthday; pass --birthday WHEN (e.g. --birthday now)"
                .into(),
            2,
        ));
    }
    let meta = polyseed_metadata(birthday, features)?;
    let (p, transformed) =
        sidecar::polyseed::Polyseed::from_bare(bytes, meta.birthday, meta.features)
            .map_err(Error::Msg)?;
    if transformed {
        eprintln!("warning: bare 19-byte Polyseed secret was not canonical; cleared the top two bits of byte 18");
    }
    Ok(p)
}

/// Parse text secret input for `polyseed encode` (typed `poly` record,
/// 16-word Monero phrase, 32-byte `polyseed_store` hex/base64,
/// or bare 19-byte hex/base64 with explicit `--birthday`).
fn parse_polyseed_encode_text(
    text: &str,
    birthday: Option<&str>,
    features: Option<u8>,
    coin: sidecar::polyseed::Coin,
    language: sidecar::polyseed::Language,
    passphrase: bool,
) -> Result<sidecar::polyseed::Polyseed, Error> {
    let explicit_meta = birthday.is_some() || features.is_some();
    let trimmed = text.trim();
    if let Some(p) = polyseed_typed(trimmed).map_err(Error::Msg)? {
        if explicit_meta {
            return Err(Error::Code(
                "typed poly input already has birthday/features; omit the overrides".into(),
                2,
            ));
        }
        return reject_double_encrypt(p, passphrase);
    }
    if trimmed.chars().any(char::is_whitespace) {
        if explicit_meta {
            return Err(Error::Code(
                "Polyseed phrase input already has birthday/features; omit the overrides".into(),
                2,
            ));
        }
        let (p, input_lang) =
            sidecar::polyseed::Polyseed::from_monero_phrase_any(trimmed).map_err(Error::Msg)?;
        let p = reject_double_encrypt(p, passphrase)?;
        if coin == sidecar::polyseed::Coin::MONERO
            && !passphrase
            && (input_lang == language || *p.encode(coin, language, None) == trimmed)
        {
            let msg = if p.is_encrypted() {
                format!(
                    "input is already an encrypted {} Monero phrase; pass --coin or --language \
                     (or decrypt with `sidecar polyseed decode --passphrase`)",
                    language.name
                )
            } else {
                format!(
                    "input is already an unencrypted {} Monero phrase; pass --passphrase, \
                     --coin or --language (or use `sidecar polyseed decode`)",
                    language.name
                )
            };
            return Err(Error::Code(msg, 2));
        }
        return Ok(p);
    }
    let bytes = sidecar::keys::import_bytes(trimmed).map_err(|e| {
        Error::Msg(format!(
            "Polyseed secret: {}\n{POLYSEED_TEXT_INPUT_HINT}",
            e.0
        ))
    })?;
    parse_polyseed_encode_bytes(&bytes, birthday, features, passphrase)
}

fn polyseed_cmd(sc: PolyseedCmd) -> Result<i32, Error> {
    match sc {
        PolyseedCmd::Encode {
            coin,
            language,
            birthday,
            features,
            passphrase,
            slip21,
            random,
            dice,
            input,
            raw,
            out,
        } => {
            if let Some(p) = &out {
                refuse_existing(p)?;
            }
            if raw && input.is_none() && stdin_tty() {
                return Err(Error::Code("--raw: pipe stdin or use --in FILE".into(), 2));
            }
            if let Some(path) = &slip21 {
                if path.poly_tail().is_some() {
                    if birthday.is_some() || features.is_some() {
                        return Err(Error::Code(
                            "--slip21 '.../poly/<birthday>/<features>' path already has birthday/features; omit the overrides"
                                .into(),
                            2,
                        ));
                    }
                } else if birthday.is_none() {
                    return Err(Error::Code(
                        "--slip21 prefix requires --birthday WHEN (e.g. --birthday now or --birthday YYYY-MM), \
                         or a full '.../poly/<birthday>/<features>' path"
                            .into(),
                        2,
                    ));
                }
            }
            // Validate explicit `--birthday` syntax before prompting.
            if let Some(s) = birthday.as_deref().filter(|&s| s != "now") {
                parse_poly_birthday(s).map_err(Error::Msg)?;
            }
            let mut derived_slip21_path: Option<String> = None;
            let mut warn_future_bday = birthday.as_deref().is_some_and(|s| s != "now");
            let p = if let Some(path) = &slip21 {
                let full_path = if path.poly_tail().is_some() {
                    warn_future_bday = true;
                    path.clone()
                } else {
                    let meta = polyseed_metadata(birthday.as_deref(), features)?;
                    path.with_poly_tail(meta.birthday, meta.features)
                        .map_err(Error::Msg)?
                };
                let seed = read_slip21_input(input.as_deref(), raw, &full_path)?;
                let p =
                    sidecar::slip21::derive_polyseed(&seed, &full_path).map_err(Error::Msg)?;
                drop(seed);
                derived_slip21_path = Some(full_path.canonical());
                p
            } else if dice {
                let meta = polyseed_metadata(birthday.as_deref(), features)?;
                let tty = stdin_tty();
                loop {
                    let rolls =
                        prompt_secret("Polyseed dice rolls (60 or more): ").map_err(Error::Io)?;
                    match sidecar::polyseed::Polyseed::from_dice(
                        &rolls,
                        meta.birthday,
                        meta.features,
                    ) {
                        Ok(p) => break p,
                        Err(m) => retry_or_fail(tty, &m).map_err(Error::Io)?,
                    }
                }
            } else if random {
                let meta = polyseed_metadata(birthday.as_deref(), features)?;
                let mut raw =
                    sidecar::random_bytes(sidecar::polyseed::SECRET_LEN).map_err(Error::Lib)?;
                raw[18] &= 0x3f;
                let p = sidecar::polyseed::Polyseed::new(&raw, meta.birthday, meta.features)
                    .map_err(Error::Msg)?;
                drop(raw);
                p
            } else if raw {
                let bytes = match &input {
                    Some(path) => {
                        let f = fs::File::open(path).map_err(|e| {
                            Error::Msg(format!("cannot read '{}': {e}", path.display()))
                        })?;
                        let b = read_secret_bounded(&f, sidecar::polyseed::STORAGE_LEN).map_err(
                            |e| Error::Msg(format!("cannot read '{}': {e}", path.display())),
                        )?;
                        if b.len() > sidecar::polyseed::STORAGE_LEN {
                            return Err(Error::Msg(format!(
                                "'{}' exceeds {} bytes (Polyseed raw input must be {} or {} bytes)",
                                path.display(),
                                sidecar::polyseed::STORAGE_LEN,
                                sidecar::polyseed::SECRET_LEN,
                                sidecar::polyseed::STORAGE_LEN
                            )));
                        }
                        b
                    }
                    None => {
                        use std::os::fd::FromRawFd;
                        let stdin = std::mem::ManuallyDrop::new(unsafe {
                            fs::File::from_raw_fd(libc::STDIN_FILENO)
                        });
                        let b = read_secret_bounded(&*stdin, sidecar::polyseed::STORAGE_LEN)
                            .map_err(Error::Io)?;
                        if b.len() > sidecar::polyseed::STORAGE_LEN {
                            return Err(Error::Msg(format!(
                                "Polyseed raw input exceeds {} bytes (expected {} or {} bytes)",
                                sidecar::polyseed::STORAGE_LEN,
                                sidecar::polyseed::SECRET_LEN,
                                sidecar::polyseed::STORAGE_LEN
                            )));
                        }
                        b
                    }
                };
                parse_polyseed_encode_bytes(&bytes, birthday.as_deref(), features, passphrase)?
            } else if let Some(path) = &input {
                let f = fs::File::open(path)
                    .map_err(|e| Error::Msg(format!("cannot read '{}': {e}", path.display())))?;
                let raw_text = read_secret_bounded(&f, 4096)
                    .map_err(|e| Error::Msg(format!("cannot read '{}': {e}", path.display())))?;
                if raw_text.len() > 4096 {
                    return Err(Error::Msg(format!(
                        "'{}' is too large for an encoded secret",
                        path.display()
                    )));
                }
                let text = std::str::from_utf8(&raw_text).map_err(|_| {
                    Error::Msg(format!(
                        "'{}' is not UTF-8 (use --raw for binary files)",
                        path.display()
                    ))
                })?;
                parse_polyseed_encode_text(
                    text,
                    birthday.as_deref(),
                    features,
                    coin,
                    language,
                    passphrase,
                )?
            } else if stdin_tty() {
                loop {
                    let s = prompt_secret("Polyseed secret: ").map_err(Error::Io)?;
                    if let Err(m) =
                        check_typable(&s, "key").and_then(|_| check_size(s.as_bytes(), 4096))
                    {
                        retry_or_fail(true, &m).map_err(Error::Io)?;
                        continue;
                    }
                    match parse_polyseed_encode_text(
                        &s,
                        birthday.as_deref(),
                        features,
                        coin,
                        language,
                        passphrase,
                    ) {
                        Ok(p) => break p,
                        Err(Error::Msg(m)) => retry_or_fail(true, &m).map_err(Error::Io)?,
                        Err(e) => return Err(e),
                    }
                }
            } else {
                let line = read_piped_line().map_err(Error::Io)?;
                parse_polyseed_encode_text(
                    &line,
                    birthday.as_deref(),
                    features,
                    coin,
                    language,
                    passphrase,
                )?
            };
            let sp = if passphrase {
                Some(prompt_polyseed_passphrase(true).map_err(Error::Io)?)
            } else {
                None
            };
            let phrase = p.encode(coin, language, sp.as_ref().map(|s| s.as_bytes()));
            drop(sp);
            let check = (!p.is_encrypted()).then(|| sidecar::keys::check_bytes(p.secret()));
            let encrypted_out = p.is_encrypted() || passphrase;
            let (y, m, d, hh, mm) = p.birthday_utc();
            let (ym_y, ym_m) = p.birthday_month();
            let bday_time = p.birthday_time();
            let bday = p.birthday;
            let feat = p.features & !sidecar::polyseed::ENCRYPTED;
            drop(p);
            let mut text = Zeroizing::new(String::with_capacity(phrase.len() + 1));
            text.push_str(&phrase);
            text.push('\n');
            drop(phrase);
            match &out {
                Some(path) => write_new_private(path, text.as_bytes())?,
                None => write_stdout_raw(text.as_bytes()).map_err(Error::Io)?,
            }
            drop(text);
            let check_suffix = check.map(|c| format!(", check {c}")).unwrap_or_default();
            let head = if let Some(canon) = &derived_slip21_path {
                format!("derived Polyseed at {canon}")
            } else if random || dice {
                "generated Polyseed".into()
            } else {
                "encoded Polyseed".into()
            };
            eprintln!(
                "{head}, coin {}, language {}, birthday index:{bday} / {ym_y:04}-{ym_m:02} (starts {y:04}-{m:02}-{d:02} {hh:02}:{mm:02} UTC), features {feat}, encrypted {encrypted_out}{check_suffix}",
                coin.name(),
                language.name,
            );
            if warn_future_bday {
                if let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                {
                    let now_secs = now.as_secs();
                    if now_secs >= 1_635_768_000 && now_secs < bday_time {
                        eprintln!(
                            "warning: birthday index:{bday} starts at {y:04}-{m:02}-{d:02} {hh:02}:{mm:02} UTC (in the future); \
                             do not fund this wallet before then, or use --birthday now"
                        );
                    }
                }
            }
            Ok(0)
        }
        PolyseedCmd::Decode {
            coin,
            language,
            passphrase,
            no_decrypt,
            check: want_check,
            format,
            index,
            out,
        } => {
            if let Some(p) = &out {
                refuse_existing(p)?;
            }
            let self_describing = matches!(
                format,
                PolyFormat::Poly | PolyFormat::Storage | PolyFormat::StorageBinary
            );
            if no_decrypt && !self_describing {
                return Err(Error::Code(
                    "--no-decrypt requires --format poly, storage or storage-binary".into(),
                    2,
                ));
            }
            if index.is_some() && format != PolyFormat::Address {
                return Err(Error::Code(
                    "--index applies only to --format address".into(),
                    2,
                ));
            }
            if format == PolyFormat::Address && coin != sidecar::polyseed::Coin::MONERO {
                return Err(Error::Code(
                    "--format address is only implemented for --coin monero".into(),
                    2,
                ));
            }
            if format == PolyFormat::Viewkey && coin != sidecar::polyseed::Coin::MONERO {
                return Err(Error::Code(
                    "--format viewkey is only implemented for --coin monero".into(),
                    2,
                ));
            }
            refuse_binary_tty(
                matches!(format, PolyFormat::Binary | PolyFormat::StorageBinary),
                &out,
            )?;
            let tty = stdin_tty();
            let checked = loop {
                let phrase = prompt_secret("Polyseed phrase: ").map_err(Error::Io)?;
                let res = sidecar::polyseed::Polyseed::parse_phrase(&phrase, coin, language);
                drop(phrase);
                match res {
                    Ok(c) if passphrase && !c.is_encrypted() => {
                        return Err(Error::Code(
                            "Polyseed phrase is not passphrase-protected; omit --passphrase".into(),
                            2,
                        ));
                    }
                    Ok(c) if !passphrase && !no_decrypt && c.is_encrypted() => {
                        let message = if self_describing {
                            "Polyseed phrase is passphrase-protected; use --passphrase or --no-decrypt"
                        } else {
                            "Polyseed phrase is passphrase-protected; use --passphrase"
                        };
                        return Err(Error::Code(message.into(), 2));
                    }
                    Ok(c) => break c,
                    Err(e) => retry_or_fail(tty, &e.to_string()).map_err(Error::Io)?,
                }
            };
            let (p, language, encrypted) = if no_decrypt {
                checked.finish_no_decrypt()
            } else {
                let sp = if passphrase {
                    Some(prompt_polyseed_passphrase(false).map_err(Error::Io)?)
                } else {
                    None
                };
                let decoded = checked
                    .finish(sp.as_ref().map(|s| s.as_bytes()))
                    .map_err(Error::Msg)?;
                drop(sp);
                decoded
            };
            if no_decrypt && !encrypted {
                eprintln!("note: --no-decrypt: phrase is not passphrase-protected; payload was already unencrypted");
            }
            let check = (!p.is_encrypted()).then(|| sidecar::keys::check_bytes(p.secret()));
            if let Some(want) = &want_check {
                let got = check
                    .as_deref()
                    .expect("--check conflicts with --no-decrypt");
                if got != want {
                    drop(p);
                    return Err(Error::Msg(format!(
                        "check mismatch: decoded check {got}, expected {want} \
                         (wrong passphrase or wrong phrase); nothing written"
                    )));
                }
            }
            let (y, m, d, hh, mm) = p.birthday_utc();
            let (ym_y, ym_m) = p.birthday_month();
            let birthday = p.birthday;
            let features = p.features & !sidecar::polyseed::ENCRYPTED;
            let bytes = match format {
                PolyFormat::Poly => {
                    let mut b = sidecar::keys::encode(&sidecar::keys::Typed {
                        noexport: false,
                        key: sidecar::keys::Key::Poly(p),
                    });
                    let cap0 = b.capacity();
                    b.push(b'\n');
                    debug_assert_eq!(b.capacity(), cap0, "poly output reallocated");
                    b
                }
                PolyFormat::Key | PolyFormat::Spendkey | PolyFormat::Viewkey => {
                    let key = match format {
                        PolyFormat::Spendkey => p.keygen_scalar(coin),
                        PolyFormat::Viewkey => p.monero_view_key(),
                        _ => p.keygen(coin),
                    };
                    drop(p);
                    let mut b = Zeroizing::new(Vec::with_capacity(65));
                    for byte in key.iter() {
                        b.push(b"0123456789abcdef"[usize::from(byte >> 4)]);
                        b.push(b"0123456789abcdef"[usize::from(byte & 15)]);
                    }
                    drop(key);
                    b.push(b'\n');
                    debug_assert_eq!(b.capacity(), 65);
                    b
                }
                PolyFormat::Address => {
                    let (major, minor) = index.unwrap_or((0, 0));
                    let addr = p.monero_address(major, minor);
                    drop(p);
                    Zeroizing::new(format!("{addr}\n").into_bytes())
                }
                PolyFormat::Storage | PolyFormat::StorageBinary => {
                    let storage = p.to_storage();
                    drop(p);
                    if format == PolyFormat::StorageBinary {
                        Zeroizing::new(storage.to_vec())
                    } else {
                        let b64 = sidecar::keys::base64url_encode(&storage[..]);
                        drop(storage);
                        let mut b = Zeroizing::new(Vec::with_capacity(b64.len() + 1));
                        b.extend_from_slice(&b64);
                        drop(b64);
                        b.push(b'\n');
                        b
                    }
                }
                PolyFormat::Hex => {
                    let mut b = Zeroizing::new(Vec::with_capacity(39));
                    for byte in p.secret() {
                        b.push(b"0123456789abcdef"[usize::from(byte >> 4)]);
                        b.push(b"0123456789abcdef"[usize::from(byte & 15)]);
                    }
                    drop(p);
                    b.push(b'\n');
                    debug_assert_eq!(b.capacity(), 39);
                    b
                }
                PolyFormat::B64 => {
                    let b64 = sidecar::keys::base64url_encode(p.secret());
                    drop(p);
                    let mut b = Zeroizing::new(Vec::with_capacity(b64.len() + 1));
                    b.extend_from_slice(&b64);
                    drop(b64);
                    b.push(b'\n');
                    b
                }
                PolyFormat::Binary => {
                    let b = Zeroizing::new(p.secret().to_vec());
                    drop(p);
                    b
                }
            };
            match &out {
                Some(path) => write_new_private(path, &bytes)?,
                None => write_stdout_raw(&bytes).map_err(Error::Io)?,
            }
            drop(bytes);
            let check_suffix = check.map(|c| format!(", check {c}")).unwrap_or_default();
            eprintln!(
                "decoded Polyseed, coin {}, language {}, birthday index:{birthday} / {ym_y:04}-{ym_m:02} (starts {y:04}-{m:02}-{d:02} {hh:02}:{mm:02} UTC), features {features}, encrypted {encrypted}{check_suffix}",
                coin.name(),
                language.name,
            );
            Ok(0)
        }
    }
}

/// Process-wide hardening, before any secret exists: disable core dumps
/// (`RLIMIT_CORE=0` on all Unix platforms) and block same-uid debugger /
/// trace attach where the OS exposes a per-process control (`PR_SET_DUMPABLE`
/// on Linux/Android, `PROC_TRACE_CTL` on FreeBSD, `PT_DENY_ATTACH` on macOS).
/// Passphrases, mnemonics and secret buffers live in ordinary heap memory, so
/// `MADV_DONTDUMP` on individual buffers alone would not cover them.
/// Fails closed: if a supported hardening call fails, refuse to run.
fn harden_process() -> Result<(), Error> {
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } != 0 {
        return Err(Error::Msg(format!(
            "cannot disable core dumps: {}",
            std::io::Error::last_os_error()
        )));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(Error::Msg(format!(
            "cannot mark process non-dumpable: {}",
            std::io::Error::last_os_error()
        )));
    }
    #[cfg(target_os = "freebsd")]
    {
        let mut trace_ctl: libc::c_int = libc::PROC_TRACE_CTL_DISABLE;
        if unsafe {
            libc::procctl(
                libc::P_PID,
                0,
                libc::PROC_TRACE_CTL,
                (&raw mut trace_ctl).cast(),
            )
        } != 0
        {
            return Err(Error::Msg(format!(
                "cannot disable process tracing: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    #[cfg(target_os = "macos")]
    if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } == -1 {
        let e = std::io::Error::last_os_error();
        // When already traced (e.g. running under lldb in development), Apple's
        // PT_DENY_ATTACH terminates or returns ENOTSUP; treat any error as fatal.
        return Err(Error::Msg(format!("cannot disable debugger attach: {e}")));
    }
    Ok(())
}

fn main() {
    // `run` returns before process::exit, so every Zeroizing buffer is dropped.
    match harden_process().and_then(|_| run()) {
        Ok(code) => std::process::exit(code),
        Err(e) => fail(e),
    }
}
