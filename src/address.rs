// SPDX-License-Identifier: CC0-1.0

use bitcoin::taproot::TapNodeHash;
use bitcoin::{Address, KnownHrp, WitnessProgram};

use crate::script::WitnessProgramExt as _;

/// Extension functionality for the [`Address`] type.
pub trait AddressExt: sealed::Sealed {
    /// Creates a pay to Merkle root address from a script tree Merkle root.
    fn p2mr(merkle_root: TapNodeHash, hrp: impl Into<KnownHrp>) -> Self;
}

impl AddressExt for Address {
    fn p2mr(merkle_root: TapNodeHash, hrp: impl Into<KnownHrp>) -> Self {
        let program = WitnessProgram::p2mr(merkle_root);
        Self::from_witness_program(program, hrp)
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Address {}
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use bitcoin::hashes::Hash;
    use bitcoin::{Network, ScriptBuf};

    use super::*;
    use crate::script::{ScriptBufExt as _, ScriptExt as _};

    fn roundtrips(addr: &Address, network: Network) {
        assert_eq!(
            Address::from_str(&addr.to_string()).unwrap().assume_checked(),
            *addr,
            "string round-trip failed for {}",
            addr,
        );
        assert_eq!(
            Address::from_script(&addr.script_pubkey(), network)
                .expect("failed to create inner address from script_pubkey"),
            *addr,
            "script round-trip failed for {}",
            addr,
        );
    }

    #[test]
    fn p2mr_from_merkle_root() {
        // test vector from the BIP-0360 construction vector p2mr_single_leaf_script_tree
        let merkle_root = TapNodeHash::from_str(
            "c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b",
        )
        .unwrap();
        let address = Address::p2mr(merkle_root, KnownHrp::Mainnet);
        assert_eq!(
            address.to_string(),
            "bc1zc5jhzjnlf8pg4mdmhfuvqpvnr2quyd9j7mye5uly6psg9twghu4ssr0v9k"
        );
        assert_eq!(address.script_pubkey(), ScriptBuf::new_p2mr(merkle_root));
        assert_eq!(address.address_type(), None);
        assert!(!address.is_spend_standard());
        roundtrips(&address, Network::Bitcoin);
    }

    #[test]
    fn p2mr_construction_vectors() {
        // scriptPubKey and bip350Address of the BIP-0360 construction vectors
        let vectors = [
            // p2mr_single_leaf_script_tree
            (
                "5220c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b",
                "bc1zc5jhzjnlf8pg4mdmhfuvqpvnr2quyd9j7mye5uly6psg9twghu4ssr0v9k",
            ),
            // p2mr_different_version_leaves
            (
                "52206c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef",
                "bc1zdskuzp4ts94h87ws0c7drmev3sf9dagewj8qsylyahfyqhf800hsam4d6e",
            ),
            // p2mr_simple_lightning_contract
            (
                "522041646f8c1fe2a96ddad7f5471bc4fee7da98794ef8c45a4f4fc6a559d60c9f6b",
                "bc1zg9jxlrqlu25kmkkh74r3h387uldfs72wlrz95n60c6j4n4svna4s4lhfhe",
            ),
            // p2mr_two_leaf_same_version
            (
                "5220ab179431c28d3b68fb798957faf5497d69c883c6fb1e1cd9f81483d87bac90cc",
                "bc1z4vtegvwz35ak37me39tl4a2f045u3q7xlv0pek0czjpas7avjrxqz20g2y",
            ),
            // p2mr_three_leaf_complex
            (
                "5220ccbd66c6f7e8fdab47b3a486f59d28262be857f30d4773f2d5ea47f7761ce0e2",
                "bc1zej7kd3hhar76k3an5jr0t8fgyc47s4lnp4rh8uk4afrlwasuur3qzgewqq",
            ),
            // p2mr_three_leaf_alternative
            (
                "52202f6b2c5397b6d68ca18e09a3f05161668ffe93a988582d55c6f07bd5b3329def",
                "bc1z9a4jc5uhkmtgegvwpx3lq5tpv68layaf3pvz64wx7paatvejnhhsv52lcv",
            ),
            // p2mr_duplicate_leaves
            (
                "52203ab4f80153012398a7df2df273b0bd3cdb839883320ff06d62e8cc1ecb351ba7",
                "bc1z8260sq2nqy3e3f7l9he88v9a8ndc8xyrxg8lqmtzarxpaje4rwnsxxww7h",
            ),
        ];
        for (script_pubkey_hex, address_str) in vectors {
            let merkle_root = TapNodeHash::from_str(&script_pubkey_hex[4..]).unwrap();
            let address = Address::p2mr(merkle_root, KnownHrp::Mainnet);
            assert_eq!(address.to_string(), address_str);
            assert_eq!(address.script_pubkey(), ScriptBuf::from_hex(script_pubkey_hex).unwrap());
            assert_eq!(address.script_pubkey(), ScriptBuf::new_p2mr(merkle_root));
            roundtrips(&address, Network::Bitcoin);
        }
    }

    #[test]
    fn p2mr_networks() {
        let merkle_root = TapNodeHash::from_str(
            "c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b",
        )
        .unwrap();
        for (network, prefix) in [
            (Network::Bitcoin, "bc1z"),
            (Network::Testnet, "tb1z"),
            (Network::Signet, "tb1z"),
            (Network::Regtest, "bcrt1z"),
        ] {
            let address = Address::p2mr(merkle_root, network);
            assert!(address.to_string().starts_with(prefix));
            assert_eq!(address.script_pubkey(), ScriptBuf::new_p2mr(merkle_root));
            roundtrips(&address, network);
        }
    }

    #[test]
    fn p2mr_bip_example() {
        // the example address of BIP-0360
        let address =
            Address::from_str("bc1zzmv50jjgxxhww6ve4g5zpewrkjqhr06fyujpm20tuezdlxmfphcqfc80ve")
                .unwrap()
                .require_network(Network::Bitcoin)
                .expect("mainnet");
        let program = address.witness_program().unwrap();
        assert!(program.is_p2mr());
        assert!(address.script_pubkey().is_p2mr());

        let merkle_root = TapNodeHash::from_slice(program.program().as_bytes()).unwrap();
        assert_eq!(Address::p2mr(merkle_root, KnownHrp::Mainnet), address);
    }
}
