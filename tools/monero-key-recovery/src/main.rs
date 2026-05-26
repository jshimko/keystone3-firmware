//! Offline Monero key-recovery tool for Keystone3 wallets.
//!
//! WHAT THIS DOES
//! --------------
//! Reconstructs your Monero **private spend key, private view key, and primary
//! address** from your Keystone BIP39 recovery phrase, reproducing the firmware's
//! EXACT derivation so the result matches your real on-device wallet.
//!
//! You need this because the Keystone firmware generates each transaction's
//! secret key randomly and never exports it (see rust/apps/monero/src/
//! signed_transaction.rs:112-117 — it writes the scalar `1` as a placeholder).
//! So a tx secret key cannot be recovered after the fact. Instead you import the
//! keys this tool prints into `monero-wallet-cli --generate-from-keys`, rescan,
//! and produce a **spend proof** (`get_spend_proof`), which proves you authored
//! the transaction without needing any tx secret key.
//!
//! SECURITY
//! --------
//! * This program makes ZERO network calls. Run it on an air-gapped / offline
//!   machine (e.g. Tails). Your spend key controls your funds.
//! * It reads the recovery phrase from stdin (not argv), so it won't land in
//!   your shell history or `ps` output.
//! * Run `--self-test` FIRST (no secrets needed): it proves this tool reproduces
//!   the firmware's published test vectors byte-for-byte before you trust it
//!   with your real phrase.
//!
//! DERIVATION (mirrors the firmware — citations are to this repo)
//! --------------------------------------------------------------
//!   seed   = BIP39(mnemonic, passphrase)
//!   raw    = BIP32 secp256k1 at m/44'/128'/{account}'/0/0
//!            (keystore::algorithms::secp256k1::get_private_key_by_seed +
//!             app_monero::key::generate_keypair)
//!   spend  = keccak256(raw)   reduced mod l       \  app_monero::key::
//!   view   = keccak256(spend) reduced mod l       /  KeyPair::from_raw_private_keys
//!   address = base58_monero(0x12 || spend·G || view·G || keccak256(..)[..4])
//!            (app_monero::address::pub_keys_to_address)
//!
//! The device ALWAYS signs Monero with account 0
//! (src/ui/gui_chain/multi/cypherpunk/gui_monero.c:160), so account 0 is the
//! default here.

use std::env;
use std::io::{self, BufRead, Write};
use std::process::ExitCode;
use std::str::FromStr;

use bitcoin::bip32::{DerivationPath, Xpriv};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::Network;
use curve25519_dalek::edwards::EdwardsPoint;
use curve25519_dalek::scalar::Scalar;
use sha3::{Digest, Keccak256};
use zeroize::Zeroize;

/// Mainnet standard-address tag (app_monero::address::pub_keys_to_address -> "12").
const MAINNET_STD_PREFIX: u8 = 0x12;

struct Derived {
    account: u32,
    sec_spend: [u8; 32],
    sec_view: [u8; 32],
    pub_spend: [u8; 32],
    pub_view: [u8; 32],
    primary_address: String,
}

impl Drop for Derived {
    fn drop(&mut self) {
        self.sec_spend.zeroize();
        self.sec_view.zeroize();
    }
}

/// Legacy Keccak-256 (Monero's hash) — matches app_monero::utils::hash::keccak256.
fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    let out = h.finalize();
    let mut r = [0u8; 32];
    r.copy_from_slice(&out);
    r
}

/// hash_to_scalar — matches app_monero::utils::hash::hash_to_scalar:
/// Scalar::from_bytes_mod_order(keccak256(data)).
fn hash_to_scalar(data: &[u8]) -> Scalar {
    Scalar::from_bytes_mod_order(keccak256(data))
}

/// Monero Base58 address from network prefix + public spend/view keys.
/// Mirrors app_monero::address::pub_keys_to_address.
fn encode_address(prefix: u8, pub_spend: &[u8; 32], pub_view: &[u8; 32]) -> String {
    let mut data = Vec::with_capacity(1 + 32 + 32 + 4);
    data.push(prefix);
    data.extend_from_slice(pub_spend);
    data.extend_from_slice(pub_view);
    let checksum = keccak256(&data);
    data.extend_from_slice(&checksum[0..4]);
    base58_monero::encode(&data).expect("base58 encode")
}

/// Reproduce the firmware's full seed -> Monero keys derivation for `account`.
fn derive(seed: &[u8], account: u32) -> Derived {
    // 1) BIP32 secp256k1 at m/44'/128'/{account}'/0/0 (coin type 128 = Monero).
    let secp = Secp256k1::new();
    let root = Xpriv::new_master(Network::Bitcoin, seed).expect("seed -> master xpriv");
    let path = DerivationPath::from_str(&format!("m/44'/128'/{account}'/0/0"))
        .expect("derivation path");
    let child = root.derive_priv(&secp, &path).expect("derive child");
    let mut raw = child.private_key.secret_bytes(); // == bitcoin::PrivateKey::to_bytes()

    // 2) Fold the secp256k1 key into Monero spend/view scalars.
    let spend = hash_to_scalar(&raw);
    let view = hash_to_scalar(&spend.to_bytes());
    raw.zeroize();

    // 3) Public keys = scalar * Ed25519 basepoint.
    let pub_spend = EdwardsPoint::mul_base(&spend).compress().to_bytes();
    let pub_view = EdwardsPoint::mul_base(&view).compress().to_bytes();

    // 4) Standard mainnet primary address.
    let primary_address = encode_address(MAINNET_STD_PREFIX, &pub_spend, &pub_view);

    Derived {
        account,
        sec_spend: spend.to_bytes(),
        sec_view: view.to_bytes(),
        pub_spend,
        pub_view,
        primary_address,
    }
}

/// Known-good vectors copied from the firmware's own unit tests:
///   rust/apps/monero/src/key.rs::test_monero_keys
///   rust/apps/monero/src/address.rs::test_get_address_from_seed
fn self_test() -> bool {
    const SEED_HEX: &str = "45a5056acbe881d7a5f2996558b303e08b4ad1daffacf6ffb757ff2a9705e6b9\
                            f806cffe3bd90ff8e3f8e8b629d9af78bcd2ed23e8c711f238308e65b62aa5f0";
    const WANT_SEC_SPEND: &str =
        "6c3895c1dfd7c3ed22be481ed5ec7f40e3d8ded84f0a3d65a542915475ca6f0e";
    const WANT_SEC_VIEW: &str =
        "17921dbd51b4a1af0b4049bc13dc7048ace1dcd8be9b8669de95b8430924ea09";
    const WANT_PUB_SPEND: &str =
        "12f38162635cf3aecf081d96158022b2a1517993100e54d62b17057f2443e749";
    const WANT_PUB_VIEW: &str =
        "e18a5360ae4b2ff71bf91c5a626e14fc2395608375b750526bc0962ed27237a1";
    const WANT_ADDRESS: &str = "42LmACF1Ce6WEs5w1nNsoPWswJQzcRdZucphf75q1bzvDMjq\
                                1vJ2iJziLGdTn1JbcPjB4iiEagCMuEnazTfaryuQKG7sw7S";

    let seed = hex::decode(SEED_HEX).expect("seed hex");
    let d = derive(&seed, 0);

    let checks = [
        ("secret spend key", hex::encode(d.sec_spend), WANT_SEC_SPEND),
        ("secret view key", hex::encode(d.sec_view), WANT_SEC_VIEW),
        ("public spend key", hex::encode(d.pub_spend), WANT_PUB_SPEND),
        ("public view key", hex::encode(d.pub_view), WANT_PUB_VIEW),
        ("primary address", d.primary_address.clone(), WANT_ADDRESS),
    ];

    let mut ok = true;
    eprintln!("Self-test against firmware vectors (rust/apps/monero/src/{{key,address}}.rs):\n");
    for (label, got, want) in &checks {
        let pass = got == want;
        ok &= pass;
        eprintln!("  [{}] {}", if pass { "OK " } else { "FAIL" }, label);
        if !pass {
            eprintln!("        got : {got}");
            eprintln!("        want: {want}");
        }
    }
    eprintln!(
        "\n{}",
        if ok {
            "PASS — this tool reproduces the firmware's derivation exactly."
        } else {
            "FAIL — do NOT trust the output. Stop and report this."
        }
    );
    ok
}

fn prompt_line(prompt: &str) -> io::Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}

struct Args {
    self_test: bool,
    seed_hex: Option<String>,
    account: u32,
    expect_address: Option<String>,
    show_secrets: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut a = Args {
        self_test: false,
        seed_hex: None,
        account: 0,
        expect_address: None,
        show_secrets: true,
    };
    let mut it = env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--self-test" => a.self_test = true,
            "--no-secrets" => a.show_secrets = false,
            "--seed-hex" => {
                a.seed_hex = Some(it.next().ok_or("--seed-hex needs a value")?)
            }
            "--account" => {
                a.account = it
                    .next()
                    .ok_or("--account needs a value")?
                    .parse()
                    .map_err(|_| "--account must be a number")?
            }
            "--expect-address" => {
                a.expect_address = Some(it.next().ok_or("--expect-address needs a value")?)
            }
            "-h" | "--help" => return Err(usage()),
            other => return Err(format!("unknown argument: {other}\n\n{}", usage())),
        }
    }
    Ok(a)
}

fn usage() -> String {
    "monero-key-recovery — reconstruct Keystone3 Monero keys offline\n\n\
     USAGE:\n  \
       monero-key-recovery [--self-test] [--account N] [--expect-address ADDR]\n  \
                           [--seed-hex HEX] [--no-secrets]\n\n\
     With no flags it prompts (on stderr) for your BIP39 phrase and an optional\n\
     passphrase, then prints your account-0 Monero keys + primary address.\n\n\
     FLAGS:\n  \
       --self-test          Verify against firmware vectors; needs no secrets.\n  \
       --account N          Account/major index (default 0; the device signs with 0).\n  \
       --expect-address A   Compare the derived primary address to A and report MATCH.\n  \
       --seed-hex HEX       Use a raw 64-byte BIP39 seed instead of a phrase.\n  \
       --no-secrets         Print only the address + public keys.\n"
        .to_string()
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };

    if args.self_test {
        return if self_test() { ExitCode::SUCCESS } else { ExitCode::FAILURE };
    }

    // Obtain the BIP39 seed.
    let seed: Vec<u8> = if let Some(hexstr) = args.seed_hex {
        match hex::decode(hexstr.trim()) {
            Ok(b) if b.len() == 64 => b,
            Ok(b) => {
                eprintln!("seed must be 64 bytes (128 hex chars); got {}", b.len());
                return ExitCode::from(2);
            }
            Err(e) => {
                eprintln!("invalid --seed-hex: {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        eprintln!("=== OFFLINE Monero key recovery — make sure this machine has no network ===\n");
        let phrase = match prompt_line("Keystone BIP39 recovery phrase: ") {
            Ok(p) if !p.trim().is_empty() => p,
            _ => {
                eprintln!("no recovery phrase entered");
                return ExitCode::from(2);
            }
        };
        let passphrase = prompt_line("Passphrase (press Enter if you didn't set one): ")
            .unwrap_or_default();

        let mnemonic = match bip39::Mnemonic::parse(phrase.trim()) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("invalid BIP39 phrase: {e}");
                return ExitCode::from(2);
            }
        };
        let mut s = mnemonic.to_seed(&passphrase);
        let v = s.to_vec();
        s.zeroize();
        v
    };

    let d = derive(&seed, args.account);

    println!("Monero account {} (BIP32 m/44'/128'/{}'/0/0)", d.account, d.account);
    println!("Primary address : {}", d.primary_address);
    println!("Public spend key: {}", hex::encode(d.pub_spend));
    println!("Public view key : {}", hex::encode(d.pub_view));

    if args.show_secrets {
        println!("\n----- SENSITIVE: anyone with these controls your funds -----");
        println!("Secret spend key: {}", hex::encode(d.sec_spend));
        println!("Secret view key : {}", hex::encode(d.sec_view));
        println!("------------------------------------------------------------");
        eprintln!(
            "\nNext: monero-wallet-cli --generate-from-keys <name>\n  \
             (enter the primary address, secret spend key, secret view key, then a\n   \
             restore height just below your transaction's block), then `refresh`,\n   \
             then  get_spend_proof <txid> \"<challenge from the DEX>\"."
        );
    }

    if let Some(expect) = args.expect_address {
        let matched = expect.trim() == d.primary_address;
        eprintln!(
            "\nAddress check vs --expect-address: {}",
            if matched {
                "MATCH — keys are correct (right phrase/passphrase/account)."
            } else {
                "NO MATCH — wrong passphrase, wrong account, or wrong wallet."
            }
        );
        if !matched {
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
}
