# monero-key-recovery

Offline reconstruction of your **Keystone3 Monero keys** (private spend key,
private view key, primary address) from your Keystone **BIP39 recovery phrase**.

It exists to solve one problem: you sent a Monero transaction with a Keystone and
now need to **prove you are the sender** (e.g. to a DEX/exchange support case),
but Keystone never gives you the transaction's secret key.

## Why you can't just "get the tx secret key"

The firmware generates each transaction's secret key randomly and **discards it** —
it is deliberately stripped from the signed data before it leaves the device:

- `rust/apps/monero/src/transfer_key.rs:29` — `tx_key = generate_random_scalar(&mut OsRng)` (random, **not** derived from your seed).
- `rust/apps/monero/src/signed_transaction.rs:112-117` — the serialized signed tx writes the scalar `1` (`Scalar::ONE`) as a placeholder instead of the real tx key.

So for an already-broadcast transaction there is **no tx secret key to recover** —
not from your seed, not from a custom firmware build. Nothing stored it.

## What to do instead: a spend proof

A Monero **spend proof** proves you authored a transaction (you owned and spent its
inputs) using your **spend key** — which *is* reproducible from your seed. It needs
no tx secret key. That's what this tool sets up:

1. Run this tool offline to print your Monero spend key, view key, and primary address.
2. `monero-wallet-cli --generate-from-keys <name>` using those values; set a restore
   height just below your transaction's block.
3. `refresh` (or `rescan_bc`) so the wallet finds the transaction.
4. Ask the DEX for a challenge string (your case number works), then:
   `get_spend_proof <txid> "<challenge>"`
5. Send the DEX the **txid + challenge + signature**. They verify with no keys:
   `check_spend_proof <txid> "<challenge>" <signature>`

> A spend proof reveals *less* than a tx secret key (no amounts/destinations) and is
> the canonical "I sent this" proof. Never give the DEX your spend key or view key.

## Is the Keystone phrase enough?

Yes. Keystone is a BIP39 device; your Monero keys are derived from that single
phrase (there is no separate Monero seed). The only extra things you must match:

- **Passphrase** — if your Monero wallet was a Keystone *passphrase* ("hidden")
  wallet, supply that exact passphrase too.
- **Account** — the device signs Monero with **account 0** (default here).

You can confirm you got it right: the printed **primary address must equal** the
Monero receive address shown on your Keystone / in Feather. Use `--expect-address`
to have the tool check this for you (it only compares public data).

## Trust it before you use it

The derivation here mirrors the firmware exactly. Verify that yourself two ways:

- **Read it** — `src/main.rs` is ~250 lines with no network code; the `derive()`
  function is annotated with the firmware source lines it mirrors.
- **Run the self-test** — reproduces the firmware's own published test vectors
  (`rust/apps/monero/src/key.rs`, `address.rs`) byte-for-byte. No secrets needed:

```bash
cargo run --release -- --self-test
```

Only enter your real recovery phrase after the self-test prints `PASS`.

## Build & run

Requires Rust (the toolchain you already use for this repo is fine) and a C
compiler (for `secp256k1`, same as the firmware build).

```bash
cd tools/monero-key-recovery
cargo run --release -- --self-test          # verify first, no secrets

# then, on an OFFLINE machine:
cargo run --release                          # prompts for phrase + passphrase
# optionally confirm against your known address:
cargo run --release -- --expect-address 4xxxxxxxx...
```

The phrase is read from **stdin** (not command-line args), so it won't appear in
your shell history or process list. The tool makes **no network connections** —
still, run it air-gapped (e.g. Tails), and treat the machine as holding live keys.

## Security notes

- Your **spend key controls your funds.** Reconstruct it only on a trusted, offline
  machine. Consider sweeping remaining balance to a fresh wallet afterward if the
  machine isn't guaranteed clean.
- The **spend-proof string is safe to share**; your keys are not.
- This tool only *reads* a phrase and *prints* keys. It never writes them anywhere.
