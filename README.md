**Minimum Supported Rust Version:** 1.63.0

# P2MR

Library for handling Pay-to-Merkle-Root (P2MR) outputs, as specified in
[BIP-0360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki), built on the Taproot
types of the [`bitcoin`](https://github.com/rust-bitcoin/rust-bitcoin) crate, version 0.32.

## High-Level Features

This library supports

* Spend information for a script tree built with `bitcoin`'s `TaprootBuilder`: the Merkle root and
a control block for each leaf
* Encoding and decoding P2MR control blocks, and checking a leaf script and its control block
against a Merkle root
* P2MR output scripts, witness programs and addresses (SegWit version 2, `bc1z...` on mainnet)
* Getting the leaf script, the control block and the annex of a P2MR spend from its witness
* `no_std` support enabled by disabling the `default-features`.

Leaf and branch hashes, Merkle branches, leaf versions and the signature message are `bitcoin`'s,
used unchanged. The library does not execute scripts and does not check whole spends.

## Known limitations

### Draft BIP

BIP-0360 is a draft, and P2MR is not active on the Bitcoin network. This library follows BIP-0360
version 0.13.0, the text proposed in [bitcoin/bips#2388](https://github.com/bitcoin/bips/pull/2388),
which is not merged.

### Anyone-can-spend outputs

Nodes that do not implement BIP-0360 treat P2MR outputs as anyone-can-spend. They generally do not
relay or mine a transaction that spends one, but such a transaction is valid to them, so funds in a
P2MR output are not safe while P2MR is not active. `AddressExt::p2mr` makes an address for any
network, mainnet included.

### Witness version 2

[BIP-0460](https://github.com/bitcoin/bips/blob/master/bip-0460.mediawiki), also a draft, claims
witness version 2 outputs with 32-byte programs too, with other rules: BIP-0341's, with
cross-input signature aggregation for key path spends. Which rules witness version 2 gets is not
settled.

### Shared with `bitcoin`'s Taproot code

This library reuses `bitcoin`'s Taproot code and shares six of its weaknesses. A caller must handle
each:

* `LeafVersion::from_consensus` refuses `0x50`, so `ControlBlock::decode` refuses control byte
`0x51` with `P2mrError::InvalidTaprootLeafVersion(0x50)`, though consensus allows it: this library
can neither represent nor spend a leaf of that version. A Merkle root made from such a leaf by hand
can still be paid to with `new_p2mr`, `WitnessProgramExt::p2mr` or `AddressExt::p2mr`; its spend is
not standard, so only a miner can move those funds. Never build a `0x50` leaf by hand: build trees
with `TaprootBuilder` and a `LeafVersion`.
* `TaprootBuilder::add_leaf_with_ver` takes any script, the empty one too, and an empty leaf is
spent by anyone who pushes one true element. Do not add an empty leaf.
* `bitcoin::taproot::Signature::from_slice` takes a 65-byte signature ending in `0x00` as
`SIGHASH_DEFAULT`, which BIP-0341 makes fail. Code that checks witness signatures with it accepts
what nodes refuse; the transaction is rejected, and no funds are lost.
* Taproot's types take P2MR data without complaint: `taproot::ControlBlock::decode` reads a P2MR
control block of depth m ≥ 1 as a Taproot one of depth m − 1 whenever its first node is a valid
x-only key, `Witness::taproot_leaf_script` gives `None` for a P2MR spend of depth zero, and the
PSBT field `tap_scripts` is keyed by Taproot's `ControlBlock`. Never hand P2MR data to Taproot
paths: use this library's `ControlBlock` and `WitnessExt`.
* `SighashCache` hashes the prevouts' amounts and scripts on its first Taproot call without
ANYONECANPAY and reuses them when a later call passes other prevouts of the same count. Without
ANYONECANPAY it does not check that the transaction has the input index, and it writes the index as
32 bits, so an index of 2^32 or more can give another input's hash. Keep one transaction and one
set of prevouts per cache, and check the input index against the transaction's inputs before asking
for a sighash.
* On `bitcoin` 0.32, `NodeInfo`'s serde, which `TapTree`'s goes through, does not read back a tree
with hidden nodes, nor a tree of known leaves through a format that is not self-describing, such as
bincode; and `NodeInfo` is equal and hashes by its root alone but orders by its root, leaves and
hidden flag. This library serializes no tree. Do not persist a tree through `NodeInfo` or `TapTree`
serde, and do not rely on `NodeInfo`'s order agreeing with its equality.

## Minimum Supported Rust Version (MSRV)

This library should always compile with any combination of features on **Rust 1.63.0**.

Some dependencies do not play nicely with our MSRV. To build on it, copy `Cargo-minimal.lock` or
`Cargo-recent.lock` to `Cargo.lock`; both hold `bitcoin` at 0.32.6.

## Release Notes

See [CHANGELOG.md](CHANGELOG.md).

## Licensing

The code in this project is licensed under the [Creative Commons CC0 1.0
Universal license](LICENSE). We use the [SPDX license list](https://spdx.org/licenses/) and [SPDX
IDs](https://spdx.dev/ids/).

The BIP-0360 test vectors in `tests/data/` are licensed under the BSD 3-Clause license, see
[`tests/data/bip360_LICENSE`](tests/data/bip360_LICENSE).
