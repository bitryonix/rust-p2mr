// SPDX-License-Identifier: CC0-1.0

use bitcoin::taproot::{LeafScript, LeafVersion, TAPROOT_ANNEX_PREFIX, TAPROOT_LEAF_MASK};
use bitcoin::{Script, Witness};

use crate::P2MR_CONTROL_BASE_SIZE;

/// Extension functionality for the [`Witness`] type.
pub trait WitnessExt: sealed::Sealed {
    /// Returns the leaf script with its version but without the Merkle proof.
    ///
    /// This does not guarantee that this represents a P2MR [`Witness`]. It merely gets the second
    /// to last or third to last element depending on the first byte of the last element being
    /// equal to 0x50 and the associated version.
    fn p2mr_leaf_script(&self) -> Option<LeafScript<&Script>>;

    /// Get the P2MR control block following [BIP-0360] rules.
    ///
    /// This does not guarantee that this represents a P2MR [`Witness`]. It merely gets the last or
    /// second to last element depending on the first byte of the last element being equal to 0x50.
    ///
    /// See [`ScriptExt::is_p2mr`](crate::ScriptExt::is_p2mr) to check whether this is actually a
    /// P2MR witness.
    ///
    /// [BIP-0360]: <https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki>
    fn p2mr_control_block(&self) -> Option<&[u8]>;

    /// Get the P2MR annex following [BIP-0360] rules.
    ///
    /// This does not guarantee that this represents a P2MR [`Witness`].
    ///
    /// See [`ScriptExt::is_p2mr`](crate::ScriptExt::is_p2mr) to check whether this is actually a
    /// P2MR witness.
    ///
    /// [BIP-0360]: <https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki>
    fn p2mr_annex(&self) -> Option<&[u8]>;
}

impl WitnessExt for Witness {
    fn p2mr_leaf_script(&self) -> Option<LeafScript<&Script>> {
        match P2mrSpend::from_witness(self) {
            Some(P2mrSpend::Script { leaf_script, control_block, .. })
                if control_block.len() >= P2MR_CONTROL_BASE_SIZE =>
            {
                let version =
                    LeafVersion::from_consensus(control_block[0] & TAPROOT_LEAF_MASK).ok()?;
                Some(LeafScript { version, script: leaf_script })
            }
            _ => None,
        }
    }

    fn p2mr_control_block(&self) -> Option<&[u8]> {
        match P2mrSpend::from_witness(self) {
            Some(P2mrSpend::Script { control_block, .. }) => Some(control_block),
            _ => None,
        }
    }

    fn p2mr_annex(&self) -> Option<&[u8]> { P2mrSpend::from_witness(self)?.annex() }
}

/// Represents a possible P2MR spend.
///
/// P2MR has no key spend, so a P2MR spend is always a script spend. This type helps representing
/// its data more cleanly when parsing the witness because there are a lot of conditions that make
/// reasoning hard. It's better to parse it at one place and pass it along.
enum P2mrSpend<'a> {
    Script { leaf_script: &'a Script, control_block: &'a [u8], annex: Option<&'a [u8]> },
}

impl<'a> P2mrSpend<'a> {
    /// Parses `Witness` to determine the parts of a P2MR spend.
    ///
    /// Note: this assumes `witness` is a P2MR spend. The function cannot figure it out for sure
    /// (without knowing the output), so it doesn't attempt to check anything other than what is
    /// required for the program to not crash.
    ///
    /// In other words, if the caller is certain that the witness is a valid P2MR spend (e.g.
    /// obtained from Bitcoin Core) then it's OK to unwrap this but not vice versa - `Some` does
    /// not imply correctness.
    fn from_witness(witness: &'a Witness) -> Option<Self> {
        // BIP-0360 says:
        //   Fail if the witness stack does not have two or more elements.
        //   Fail if the witness stack has exactly two elements and the first byte of the last
        //   element is 0x50.
        //   If there are at least three witness elements, and the first byte of the last element
        //   is 0x50, this last element is called annex a and is removed from the witness stack.
        //
        // However here we're not removing anything, so we have to adjust the numbers to account
        // for the fact that annex is still there.
        match witness.len() {
            0 | 1 => None,
            2 if witness.last().expect("len > 0").starts_with(&[TAPROOT_ANNEX_PREFIX]) => None,
            // 2 => this is script spend without annex - same as when there are 3+ elements and the
            //   last one does NOT start with TAPROOT_ANNEX_PREFIX. This is handled in the catchall
            //   arm.
            3.. if witness.last().expect("len > 0").starts_with(&[TAPROOT_ANNEX_PREFIX]) => {
                let spend = P2mrSpend::Script {
                    leaf_script: Script::from_bytes(witness.third_to_last().expect("len > 2")),
                    control_block: witness.second_to_last().expect("len > 1"),
                    annex: witness.last(),
                };
                Some(spend)
            }
            _ => {
                let spend = P2mrSpend::Script {
                    leaf_script: Script::from_bytes(witness.second_to_last().expect("len > 1")),
                    control_block: witness.last().expect("len > 0"),
                    annex: None,
                };
                Some(spend)
            }
        }
    }

    fn annex(&self) -> Option<&'a [u8]> {
        match self {
            P2mrSpend::Script { annex, .. } => *annex,
        }
    }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Witness {}
}

#[cfg(test)]
mod tests {
    use bitcoin::consensus::{deserialize, serialize};
    use bitcoin::hex::test_hex_unwrap as hex;

    use super::*;

    #[test]
    fn get_p2mr_leaf_script() {
        let tapscript = hex!("deadbeef");
        let control_block = hex!("c1");
        // annex starting with 0x50 causes the branching logic.
        let annex = hex!("50");

        let witness_vec = vec![tapscript.clone(), control_block.clone()];
        let witness_vec_annex = vec![tapscript.clone(), control_block, annex];

        let witness_serialized: Vec<u8> = serialize(&witness_vec);
        let witness_serialized_annex: Vec<u8> = serialize(&witness_vec_annex);

        let witness = deserialize::<Witness>(&witness_serialized[..]).unwrap();
        let witness_annex = deserialize::<Witness>(&witness_serialized_annex[..]).unwrap();

        let expected_leaf_script =
            LeafScript { version: LeafVersion::TapScript, script: Script::from_bytes(&tapscript) };

        // With or without annex, the tapscript should be returned.
        assert_eq!(witness.p2mr_leaf_script().unwrap(), expected_leaf_script);
        assert_eq!(witness_annex.p2mr_leaf_script().unwrap(), expected_leaf_script);
    }

    #[test]
    fn get_p2mr_leaf_script_from_keypath_witness() {
        let signature = hex!("deadbeef");
        // annex starting with 0x50 causes the branching logic.
        let annex = hex!("50");

        let witness_vec = vec![signature.clone()];
        let witness_vec_annex = vec![signature, annex];

        let witness_serialized: Vec<u8> = serialize(&witness_vec);
        let witness_serialized_annex: Vec<u8> = serialize(&witness_vec_annex);

        let witness = deserialize::<Witness>(&witness_serialized[..]).unwrap();
        let witness_annex = deserialize::<Witness>(&witness_serialized_annex[..]).unwrap();

        // With or without annex, no tapscript should be returned.
        assert_eq!(witness.p2mr_leaf_script(), None);
        assert_eq!(witness_annex.p2mr_leaf_script(), None);
    }

    #[test]
    fn get_p2mr_control_block() {
        let tapscript = hex!("deadbeef");
        let control_block = hex!("02");
        // annex starting with 0x50 causes the branching logic.
        let annex = hex!("50");
        let signature = vec![0xff; 64];

        let witness_vec = vec![tapscript.clone(), control_block.clone()];
        let witness_vec_annex = vec![tapscript, control_block.clone(), annex.clone()];
        let witness_vec_key_spend_annex = vec![signature, annex];

        let witness_serialized: Vec<u8> = serialize(&witness_vec);
        let witness_serialized_annex: Vec<u8> = serialize(&witness_vec_annex);
        let witness_serialized_key_spend_annex: Vec<u8> = serialize(&witness_vec_key_spend_annex);

        let witness = deserialize::<Witness>(&witness_serialized[..]).unwrap();
        let witness_annex = deserialize::<Witness>(&witness_serialized_annex[..]).unwrap();
        let witness_key_spend_annex =
            deserialize::<Witness>(&witness_serialized_key_spend_annex[..]).unwrap();

        // With or without annex, the control block should be returned.
        assert_eq!(witness.p2mr_control_block(), Some(&control_block[..]));
        assert_eq!(witness_annex.p2mr_control_block(), Some(&control_block[..]));
        assert!(witness_key_spend_annex.p2mr_control_block().is_none());
    }

    #[test]
    fn get_p2mr_annex() {
        let tapscript = hex!("deadbeef");
        let control_block = hex!("02");
        // annex starting with 0x50 causes the branching logic.
        let annex = hex!("50");

        let witness_vec = vec![tapscript.clone(), control_block.clone()];
        let witness_vec_annex = vec![tapscript, control_block, annex.clone()];

        let witness_serialized: Vec<u8> = serialize(&witness_vec);
        let witness_serialized_annex: Vec<u8> = serialize(&witness_vec_annex);

        let witness = deserialize::<Witness>(&witness_serialized[..]).unwrap();
        let witness_annex = deserialize::<Witness>(&witness_serialized_annex[..]).unwrap();

        // Without annex, none should be returned; with annex, the annex.
        assert_eq!(witness.p2mr_annex(), None);
        assert_eq!(witness_annex.p2mr_annex(), Some(&annex[..]));

        // Now for the witnesses of a Taproot keyspend
        let signature = hex!("deadbeef");
        // annex starting with 0x50 causes the branching logic.
        let annex = hex!("50");

        let witness_vec = vec![signature.clone()];
        let witness_vec_annex = vec![signature, annex];

        let witness_serialized: Vec<u8> = serialize(&witness_vec);
        let witness_serialized_annex: Vec<u8> = serialize(&witness_vec_annex);

        let witness = deserialize::<Witness>(&witness_serialized[..]).unwrap();
        let witness_annex = deserialize::<Witness>(&witness_serialized_annex[..]).unwrap();

        // Neither is a P2MR spend: two elements ending in an annex are refused, not a keyspend.
        assert_eq!(witness.p2mr_annex(), None);
        assert_eq!(witness_annex.p2mr_annex(), None);
    }

    #[test]
    fn p2mr_spend_element_count() {
        let annex = hex!("50ab");

        for len in 0..=5 {
            let elements: Vec<Vec<u8>> = (0..len).map(|i| vec![0xc1, i]).collect();
            let mut elements_annex = elements.clone();
            elements_annex.push(annex.clone());
            let witness = Witness::from_slice(&elements);
            let witness_annex = Witness::from_slice(&elements_annex);

            // With or without annex, at least two elements other than the annex are needed.
            if len < 2 {
                for witness in [&witness, &witness_annex] {
                    assert_eq!(witness.p2mr_leaf_script(), None);
                    assert_eq!(witness.p2mr_control_block(), None);
                    assert_eq!(witness.p2mr_annex(), None);
                }
            } else {
                let leaf_script = &elements[elements.len() - 2];
                let control_block = &elements[elements.len() - 1];
                let expected_leaf_script = LeafScript {
                    version: LeafVersion::TapScript,
                    script: Script::from_bytes(leaf_script),
                };
                for witness in [&witness, &witness_annex] {
                    assert_eq!(witness.p2mr_leaf_script(), Some(expected_leaf_script));
                    assert_eq!(witness.p2mr_control_block(), Some(&control_block[..]));
                }
                assert_eq!(witness.p2mr_annex(), None);
                assert_eq!(witness_annex.p2mr_annex(), Some(&annex[..]));
            }
        }
    }

    #[test]
    fn p2mr_spend_empty_last_element() {
        let tapscript = hex!("deadbeef");
        let control_block = hex!("c1");
        let annex = hex!("50");
        let empty = vec![];

        // An empty last element is not an annex: it is the control block, too short for a leaf
        // version.
        for elements in [
            vec![tapscript.clone(), empty.clone()],
            vec![tapscript.clone(), control_block.clone(), empty.clone()],
        ] {
            let witness = Witness::from_slice(&elements);
            assert_eq!(witness.p2mr_leaf_script(), None);
            assert_eq!(witness.p2mr_control_block(), Some(&empty[..]));
            assert_eq!(witness.p2mr_annex(), None);
        }

        let witness = Witness::from_slice(&[tapscript, empty.clone(), annex.clone()]);
        assert_eq!(witness.p2mr_leaf_script(), None);
        assert_eq!(witness.p2mr_control_block(), Some(&empty[..]));
        assert_eq!(witness.p2mr_annex(), Some(&annex[..]));

        let witness = Witness::from_slice(&[empty.clone(), control_block]);
        let expected_leaf_script =
            LeafScript { version: LeafVersion::TapScript, script: Script::from_bytes(&empty) };
        assert_eq!(witness.p2mr_leaf_script(), Some(expected_leaf_script));
    }

    #[test]
    fn p2mr_leaf_script_version() {
        let tapscript = hex!("deadbeef");
        let annex = hex!("50");

        for first_byte in 0..=u8::MAX {
            for len in [1, 33] {
                let mut control_block = vec![0xab; len];
                control_block[0] = first_byte;
                let mut witnesses =
                    vec![Witness::from_slice(&[&tapscript, &control_block, &annex])];
                // As the last element, a control block starting with 0x50 would be an annex.
                if first_byte != 0x50 {
                    witnesses.push(Witness::from_slice(&[&tapscript, &control_block]));
                }

                for witness in witnesses {
                    let leaf_script = witness.p2mr_leaf_script();
                    if first_byte & 0xfe == 0x50 {
                        assert_eq!(leaf_script, None);
                    } else {
                        let leaf_script = leaf_script.unwrap();
                        assert_eq!(leaf_script.version.to_consensus(), first_byte & 0xfe);
                        assert_eq!(leaf_script.script, Script::from_bytes(&tapscript));
                    }
                    assert_eq!(witness.p2mr_control_block(), Some(&control_block[..]));
                }
            }
        }

        let version = |first_byte| {
            let witness = Witness::from_slice(&[&tapscript[..], &[first_byte]]);
            witness.p2mr_leaf_script().map(|leaf_script| leaf_script.version)
        };
        assert_eq!(version(0xc0), Some(LeafVersion::TapScript));
        assert_eq!(version(0xc1), Some(LeafVersion::TapScript));
        assert_eq!(version(0xfb), Some(LeafVersion::from_consensus(0xfa).unwrap()));
        assert_eq!(version(0x51), None);
        // Two elements, the last starting with 0x50, are not a P2MR spend.
        assert_eq!(version(0x50), None);
    }
}
