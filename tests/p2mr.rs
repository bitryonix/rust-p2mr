// SPDX-License-Identifier: CC0-1.0

//! Tests for P2MR types. Data lives in `tests/data`, which is excluded when publishing.

use core::str::FromStr;

use bitcoin::hex::FromHex;
use bitcoin::taproot::{LeafVersion, TapLeafHash, TapNodeHash, TaprootBuilder};
use bitcoin::{Address, KnownHrp, ScriptBuf};
use p2mr::{AddressExt as _, ControlBlock, P2mrSpendInfo, ScriptBufExt as _};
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

fn bip_360_read_json(json_str: &str) -> serde_json::Value {
    let mut deserializer = serde_json::Deserializer::from_str(json_str);
    deserializer.disable_recursion_limit();
    let value =
        serde_json::Value::deserialize(&mut deserializer).expect("JSON was not well-formatted");
    deserializer.end().expect("JSON was not well-formatted");
    value
}
