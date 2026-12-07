// SPDX-License-Identifier: CC0-1.0

//! Tests for P2MR sighash computation. Data lives in `tests/data`, which is excluded when
//! publishing.

use core::str::FromStr;

use bitcoin::consensus::{deserialize, Encodable as _};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{self, SecretKey};
use bitcoin::sighash::{Annex, Prevouts, SighashCache, TapSighash, TapSighashType};
use bitcoin::taproot::{self, LeafVersion, TapLeafHash, TapNodeHash};
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut, Witness};
use p2mr::{ControlBlock, ScriptExt as _};
use serde::Deserialize;

#[test]
#[allow(clippy::too_many_lines)]
fn bip_360_sighash_tests() {
    fn find_leaf<'a>(
        v: &'a serde_json::Value,
        id: &serde_json::Value,
    ) -> Option<&'a serde_json::Value> {
        if v.is_array() {
            v.as_array().unwrap().iter().find_map(|node| find_leaf(node, id))
        } else if v["id"] == *id {
            Some(v)
        } else {
            None
        }
    }

    let data = bip_360_read_json(include_str!("data/bip360_spending.json"));

    assert_eq!(data["version"], 1u64);
    let secp = &secp256k1::Secp256k1::new();

    for script_path in data["scriptPathSpending"].as_array().unwrap() {
        let raw_unsigned_tx = deserialize::<Transaction>(
            &Vec::<u8>::from_hex(script_path["given"]["rawUnsignedTx"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let utxos = script_path["given"]["utxosSpent"]
            .as_array()
            .unwrap()
            .iter()
            .map(|txo| TxOut {
                value: Amount::from_sat(txo["amountSats"].as_u64().unwrap()),
                script_pubkey: ScriptBuf::from_hex(txo["scriptPubKey"].as_str().unwrap()).unwrap(),
            })
            .collect::<Vec<_>>();

        // Test intermediary
        let mut cache = SighashCache::new(&raw_unsigned_tx);

        // `SighashCache` keeps its caches private to `bitcoin`, so they are computed here as it
        // computes them.
        let mut enc_prevouts = sha256::Hash::engine();
        let mut enc_sequences = sha256::Hash::engine();
        for txin in &raw_unsigned_tx.input {
            txin.previous_output.consensus_encode(&mut enc_prevouts).unwrap();
            txin.sequence.consensus_encode(&mut enc_sequences).unwrap();
        }
        let mut enc_outputs = sha256::Hash::engine();
        for txout in &raw_unsigned_tx.output {
            txout.consensus_encode(&mut enc_outputs).unwrap();
        }
        let mut enc_amounts = sha256::Hash::engine();
        let mut enc_script_pubkeys = sha256::Hash::engine();
        for prevout in &utxos {
            prevout.value.consensus_encode(&mut enc_amounts).unwrap();
            prevout.script_pubkey.consensus_encode(&mut enc_script_pubkeys).unwrap();
        }

        let expected = &script_path["intermediary"];
        let hash = |name: &str| sha256::Hash::from_str(expected[name].as_str().unwrap()).unwrap();
        // Compute all caches
        assert_eq!(hash("hashAmounts"), sha256::Hash::from_engine(enc_amounts));
        assert_eq!(hash("hashOutputs"), sha256::Hash::from_engine(enc_outputs));
        assert_eq!(hash("hashPrevouts"), sha256::Hash::from_engine(enc_prevouts));
        assert_eq!(hash("hashScriptPubkeys"), sha256::Hash::from_engine(enc_script_pubkeys));
        assert_eq!(hash("hashSequences"), sha256::Hash::from_engine(enc_sequences));

        for inp in script_path["inputSpending"].as_array().unwrap() {
            let tx_ind = inp["given"]["txinIndex"].as_u64().unwrap() as usize;
            let leaf = find_leaf(&inp["given"]["scriptTree"], &inp["given"]["leafId"]).unwrap();
            let script = ScriptBuf::from_hex(leaf["script"].as_str().unwrap()).unwrap();
            let leaf_ver =
                LeafVersion::from_consensus(leaf["leafVersion"].as_u64().unwrap() as u8).unwrap();
            let annex_inner =
                inp["given"]["annex"].as_str().map(|annex| Vec::<u8>::from_hex(annex).unwrap());

            let expected = &inp["intermediary"];
            let expected_witness = Witness::from_slice(
                &inp["expected"]["witness"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|elem| Vec::<u8>::from_hex(elem.as_str().unwrap()).unwrap())
                    .collect::<Vec<_>>(),
            );

            // tests
            let script_pubkey = &utxos[tx_ind].script_pubkey;
            assert!(script_pubkey.is_p2mr());
            let merkle_root = TapNodeHash::from_slice(&script_pubkey.as_bytes()[2..]).unwrap();
            let leaf_hash = TapLeafHash::from_script(&script, leaf_ver);
            let ctrl_blk = ControlBlock::decode(
                &Vec::<u8>::from_hex(expected["controlBlock"].as_str().unwrap()).unwrap(),
            )
            .unwrap();

            assert_eq!(
                TapLeafHash::from_str(expected["leafHash"].as_str().unwrap()).unwrap(),
                leaf_hash
            );
            assert_eq!(
                TapNodeHash::from_str(expected["merkleRoot"].as_str().unwrap()).unwrap(),
                merkle_root
            );
            assert!(ctrl_blk.verify_p2mr_commitment(merkle_root, &script));

            let mut witness = Witness::new();
            if let Some(privkey) = inp["given"]["privkey"].as_str() {
                let priv_key = SecretKey::from_str(privkey).unwrap();
                let hash_ty = TapSighashType::from_consensus_u8(
                    inp["given"]["hashType"].as_u64().unwrap() as u8,
                )
                .unwrap();
                let annex = annex_inner.as_deref().map(|annex| Annex::new(annex).unwrap());
                // All our tests use the default `0xFFFFFFFF` codeseparator value
                let leaf_hash = Some((leaf_hash, 0xFFFF_FFFF));

                let keypair = secp256k1::Keypair::from_secret_key(secp, &priv_key);
                let mut sig_msg = Vec::new();
                cache
                    .taproot_encode_signing_data_to(
                        &mut sig_msg,
                        tx_ind,
                        &Prevouts::All(&utxos),
                        annex.clone(),
                        leaf_hash,
                        hash_ty,
                    )
                    .unwrap();
                let sighash = cache
                    .taproot_signature_hash(
                        tx_ind,
                        &Prevouts::All(&utxos),
                        annex,
                        leaf_hash,
                        hash_ty,
                    )
                    .unwrap();

                let msg = secp256k1::Message::from(sighash);
                let signature = secp.sign_schnorr_with_aux_rand(&msg, &keypair, &[0u8; 32]);

                assert_eq!(expected["sigMsg"], sig_msg.to_lower_hex_string());
                assert_eq!(
                    TapSighash::from_str(expected["sigHash"].as_str().unwrap()).unwrap(),
                    sighash
                );
                witness.push(taproot::Signature { signature, sighash_type: hash_ty }.to_vec());
            } else {
                // An input spent without a signature has no signature message.
                assert!(inp["given"]["hashType"].is_null());
                assert!(expected["sigMsg"].is_null());
                assert!(expected["sigHash"].is_null());
            }
            witness.push(script.as_bytes());
            witness.push(ctrl_blk.serialize());
            if let Some(annex) = annex_inner {
                witness.push(annex);
            }
            assert_eq!(expected_witness, witness);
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
