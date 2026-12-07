// SPDX-License-Identifier: CC0-1.0

//! Tests for P2MR types. Data lives in `tests/data`, which is excluded when publishing.

use core::str::FromStr;

use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::hex::FromHex;
use bitcoin::sighash::InvalidSighashTypeError;
use bitcoin::taproot::{
    self, IncompleteBuilderError, LeafVersion, SigFromSliceError, TapLeafHash, TapNodeHash,
    TaprootBuilder, TaprootBuilderError,
};
use bitcoin::{Address, KnownHrp, ScriptBuf, Transaction, Witness};
use p2mr::{
    AddressExt as _, ControlBlock, P2mrError, P2mrSpendInfo, ScriptBufExt as _, ScriptExt as _,
    WitnessExt as _,
};
use serde::Deserialize;

#[test]
fn bip_360_tests() {
    fn process_script_trees(
        v: &serde_json::Value,
        mut builder: TaprootBuilder,
        leaves: &mut Vec<(ScriptBuf, LeafVersion, u8)>,
        depth: u8,
    ) -> TaprootBuilder {
        if v.is_null() {
            // nothing to push
        } else if v.is_array() {
            for leaf in v.as_array().unwrap() {
                builder = process_script_trees(leaf, builder, leaves, depth + 1);
            }
        } else {
            let script = ScriptBuf::from_hex(v["script"].as_str().unwrap()).unwrap();
            let ver =
                LeafVersion::from_consensus(v["leafVersion"].as_u64().unwrap() as u8).unwrap();
            leaves.push((script.clone(), ver, depth));
            builder = builder.add_leaf_with_ver(depth, script, ver).unwrap();
        }
        builder
    }

    for data in [
        bip_360_read_json(include_str!("data/bip360_construction.json")),
        bip_360_read_json(include_str!("data/bip360_pqc_construction.json")),
    ] {
        // Check the version of data
        assert!(data["version"] == 1);

        for arr in data["test_vectors"].as_array().unwrap() {
            // process the tree
            let script_tree = &arr["given"]["scriptTree"];
            if script_tree.is_null() {
                // a P2MR output needs a script tree
                assert!(arr["intermediary"]["merkleRoot"].is_null());
                continue;
            }
            let expected_merkle_root =
                TapNodeHash::from_str(arr["intermediary"]["merkleRoot"].as_str().unwrap()).unwrap();
            let leaf_hashes = arr["intermediary"]["leafHashes"].as_array().unwrap();
            let ctrl_blks = arr["expected"]["scriptPathControlBlocks"].as_array().unwrap();
            let mut builder = TaprootBuilder::new();
            let mut leaves = vec![];
            builder = process_script_trees(script_tree, builder, &mut leaves, 0);
            let node_info = builder.try_into_node_info().unwrap();
            let spend_info = P2mrSpendInfo::from_node_info(node_info.clone());
            // Each leaf's own block, since `control_block` gives the shortest for a repeated leaf.
            for (i, (script, ver, depth)) in leaves.iter().enumerate() {
                let expected_leaf_hash = leaf_hashes[i].as_str().unwrap();
                let expected_ctrl_blk = ControlBlock::decode(
                    &Vec::<u8>::from_hex(ctrl_blks[i].as_str().unwrap()).unwrap(),
                )
                .unwrap();

                let leaf_hash = TapLeafHash::from_script(script, *ver);
                let leaf_node = node_info
                    .leaf_nodes()
                    .find(|leaf| leaf.leaf_hash() == Some(leaf_hash) && leaf.depth() == *depth)
                    .unwrap();
                let ctrl_blk = ControlBlock {
                    leaf_version: *ver,
                    merkle_branch: leaf_node.merkle_branch().clone(),
                };
                assert_eq!(leaf_hash.to_string(), expected_leaf_hash);
                assert_eq!(ctrl_blk, expected_ctrl_blk);
            }
            let expected_spk =
                ScriptBuf::from_hex(arr["expected"]["scriptPubKey"].as_str().unwrap()).unwrap();
            let expected_addr =
                Address::from_str(arr["expected"]["bip350Address"].as_str().unwrap())
                    .unwrap()
                    .assume_checked();

            let merkle_root = spend_info.merkle_root();
            let addr = Address::p2mr(merkle_root, KnownHrp::Mainnet);
            let spk = ScriptBuf::new_p2mr(merkle_root);

            assert_eq!(expected_merkle_root, merkle_root);
            assert_eq!(expected_addr, addr);
            assert_eq!(expected_spk, spk);
        }
    }
}

#[test]
fn bip_360_missing_script_tree() {
    for (data, id) in [
        (
            bip_360_read_json(include_str!("data/bip360_construction.json")),
            "p2mr_null_or_missing_script_tree_error",
        ),
        (
            bip_360_read_json(include_str!("data/bip360_pqc_construction.json")),
            "p2mr_missing_leaf_script_tree_error",
        ),
    ] {
        let vector = bip_360_vector(&data["test_vectors"], id);
        assert!(vector["given"]["scriptTree"].is_null());
        assert_eq!(
            vector["expected"]["error"],
            "P2MR requires a script tree with at least one leaf"
        );
    }

    // A tree without leaves has no Merkle root, so no P2MR output can be made from it.
    assert_eq!(
        TaprootBuilder::new().try_into_node_info(),
        Err(IncompleteBuilderError::NotFinalized(TaprootBuilder::new()))
    );
    assert_eq!(P2mrSpendInfo::with_huffman_tree(vec![]), Err(TaprootBuilderError::EmptyTree));
}

#[test]
fn bip_360_misuse_with_pubkey() {
    // P2MR has no key path and nothing in this crate takes an internal key, so the output this
    // vector refuses cannot be built with it.
    let data = bip_360_read_json(include_str!("data/bip360_construction.json"));
    let vector =
        bip_360_vector(&data["test_vectors"], "p2mr_misuse_v2_witness_version_with_pubkey_error");
    assert!(vector["given"]["internalPubkey"].is_string());
    assert!(vector["given"]["scriptTree"].is_null());
    assert_eq!(vector["expected"]["error"], "P2MR does not support internal pubkeys");
}

#[test]
fn bip_360_spend_tampered_merkle_path() {
    let (witness, merkle_root) =
        bip_360_invalid_spend("p2mr_spend_tampered_merkle_path", "witness program mismatch");
    let leaf_script = witness.p2mr_leaf_script().unwrap();
    let control_block = ControlBlock::decode(witness.p2mr_control_block().unwrap()).unwrap();

    assert!(!control_block.verify_p2mr_commitment(merkle_root, leaf_script.script));
}

#[test]
fn bip_360_spend_control_byte_low_bit_zero() {
    let (witness, _) =
        bip_360_invalid_spend("p2mr_spend_control_byte_low_bit_zero", "invalid control byte");
    let control_block = witness.p2mr_control_block().unwrap();

    assert_eq!(ControlBlock::decode(control_block), Err(P2mrError::InvalidControlByte(0xc0)));
}

#[test]
fn bip_360_spend_control_block_too_deep() {
    // The vector says "invalid control block size", Bitcoin Core's refusal of a control block
    // longer than 4097 bytes. Its size is of the form 1 + 32*m, so here it is refused for its depth.
    let (witness, _) =
        bip_360_invalid_spend("p2mr_spend_control_block_too_deep", "invalid control block size");
    let control_block = witness.p2mr_control_block().unwrap();

    assert_eq!(ControlBlock::decode(control_block), Err(P2mrError::InvalidMerkleTreeDepth(129)));
}

#[test]
fn bip_360_spend_empty_control_block() {
    let (witness, _) =
        bip_360_invalid_spend("p2mr_spend_empty_control_block", "invalid control block size");
    let control_block = witness.p2mr_control_block().unwrap();

    assert_eq!(ControlBlock::decode(control_block), Err(P2mrError::InvalidControlBlockSize(0)));
}

#[test]
fn bip_360_spend_control_block_bad_length() {
    let (witness, _) =
        bip_360_invalid_spend("p2mr_spend_control_block_bad_length", "invalid control block size");
    let control_block = witness.p2mr_control_block().unwrap();

    assert_eq!(ControlBlock::decode(control_block), Err(P2mrError::InvalidControlBlockSize(34)));
}

#[test]
fn bip_360_spend_empty_witness() {
    let (witness, _) = bip_360_invalid_spend("p2mr_spend_empty_witness", "empty witness");
    assert!(witness.is_empty());

    assert_eq!(witness.p2mr_control_block(), None);
    assert_eq!(witness.p2mr_leaf_script(), None);
}

#[test]
fn bip_360_spend_single_witness_element() {
    let (witness, _) = bip_360_invalid_spend(
        "p2mr_spend_single_witness_element",
        "fewer than two witness elements",
    );
    assert_eq!(witness.len(), 1);

    assert_eq!(witness.p2mr_control_block(), None);
    assert_eq!(witness.p2mr_leaf_script(), None);
}

#[test]
fn bip_360_spend_two_elements_ending_in_annex() {
    let (witness, _) = bip_360_invalid_spend(
        "p2mr_spend_two_elements_ending_in_annex",
        "annex with fewer than two remaining witness elements",
    );
    assert_eq!(witness.len(), 2);

    assert_eq!(witness.p2mr_control_block(), None);
    assert_eq!(witness.p2mr_leaf_script(), None);
}

#[test]
fn bip_360_spend_undefined_hash_type() {
    // The signature's undefined hash type is refused here; that the spend fails needs its script
    // to run, which this crate does not do.
    let (witness, _) = bip_360_invalid_spend("p2mr_spend_undefined_hash_type", "invalid hash type");
    let signature = &witness[0];

    assert_eq!(
        taproot::Signature::from_slice(signature),
        Err(SigFromSliceError::SighashType(InvalidSighashTypeError(0x80)))
    );
}

fn bip_360_read_json(json_str: &str) -> serde_json::Value {
    let mut deserializer = serde_json::Deserializer::from_str(json_str);
    deserializer.disable_recursion_limit();
    let value =
        serde_json::Value::deserialize(&mut deserializer).expect("JSON was not well-formatted");
    deserializer.end().expect("JSON was not well-formatted");
    value
}

fn bip_360_vector<'a>(vectors: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    vectors.as_array().unwrap().iter().find(|vector| vector["id"] == id).unwrap()
}

// Returns the witness of the invalid spend `id`, whose expected error is `error`, and the Merkle
// root of the output it spends. Of BIP-0360's invalid spends, p2mr_spend_invalid_signature and
// p2mr_spend_depth_zero_missing_signature are refused only by running their scripts, which this
// crate does not do, so they have no test here.
fn bip_360_invalid_spend(id: &str, error: &str) -> (Witness, TapNodeHash) {
    let data = bip_360_read_json(include_str!("data/bip360_spending.json"));
    assert!(data["version"] == 1);

    let spend = bip_360_vector(&data["invalidSpending"], id);
    assert_eq!(spend["expected"]["error"], error);
    let mut tx = deserialize::<Transaction>(
        &Vec::<u8>::from_hex(spend["given"]["rawTx"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let script_pubkey =
        ScriptBuf::from_hex(spend["given"]["utxoSpent"]["scriptPubKey"].as_str().unwrap()).unwrap();
    assert!(script_pubkey.is_p2mr());
    let merkle_root = TapNodeHash::from_slice(&script_pubkey.as_bytes()[2..]).unwrap();

    assert_eq!(tx.input.len(), 1);
    (tx.input.remove(0).witness, merkle_root)
}
