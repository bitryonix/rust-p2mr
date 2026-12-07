// SPDX-License-Identifier: CC0-1.0

//! Bitcoin Pay-to-Merkle-Root (P2MR).
//!
//! This crate provides support for [BIP-0360] outputs, built on the Taproot types of the `bitcoin`
//! crate.
//!
//! [BIP-0360]: <https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki>

#![cfg_attr(all(not(feature = "std"), not(test)), no_std)]
// Experimental features we need.
#![doc(test(attr(warn(unused))))]
// Coding conventions.
#![warn(deprecated_in_future)]
#![warn(missing_docs)]

extern crate alloc;

/// Re-export the `bitcoin` crate.
pub extern crate bitcoin;

#[cfg(feature = "serde")]
/// Re-export the `serde` crate.
pub extern crate serde;

use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;

use bitcoin::io::{self, Write};
use bitcoin::taproot::{
    LeafVersion, TapNodeHash, TaprootMerkleBranch, TAPROOT_CONTROL_MAX_NODE_COUNT,
    TAPROOT_CONTROL_NODE_SIZE, TAPROOT_LEAF_MASK,
};
use bitcoin::Script;
#[cfg(feature = "serde")]
use serde::{Deserialize, Serialize};

/// P2MR control base size.
pub const P2MR_CONTROL_BASE_SIZE: usize = 1;
/// P2MR control max size.
pub const P2MR_CONTROL_MAX_SIZE: usize =
    P2MR_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * TAPROOT_CONTROL_MAX_NODE_COUNT;

/// Control block data structure used in Tapscript satisfaction of a P2MR output.
///
/// Unlike a Taproot control block it has no internal key and no output key parity: its first byte
/// is the leaf version with the least significant bit set to 1.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(Serialize, Deserialize))]
pub struct ControlBlock {
    /// The tapleaf version.
    pub leaf_version: LeafVersion,
    /// The Merkle proof of a script associated with this leaf.
    pub merkle_branch: TaprootMerkleBranch,
}

impl ControlBlock {
    /// Decodes bytes representing a `ControlBlock`.
    ///
    /// This is an extra witness element that provides the proof that P2MR script pubkey is
    /// correctly computed with some specified leaf hash. This is the last element in P2MR witness
    /// when spending an output via script path.
    ///
    /// # Errors
    ///
    /// - [`P2mrError::InvalidControlBlockSize`] if `sl` is not of size 1 + 32N for any N >= 0.
    /// - [`P2mrError::InvalidControlByte`] if the last bit of first byte of `sl` is not 1.
    /// - [`P2mrError::InvalidTaprootLeafVersion`] if first byte of `sl` is not a valid leaf version.
    /// - [`P2mrError::InvalidMerkleTreeDepth`] if Merkle tree is too deep (more than 128 levels).
    pub fn decode(sl: &[u8]) -> Result<Self, P2mrError> {
        if sl.len() < P2MR_CONTROL_BASE_SIZE
            || (sl.len() - P2MR_CONTROL_BASE_SIZE) % TAPROOT_CONTROL_NODE_SIZE != 0
        {
            return Err(P2mrError::InvalidControlBlockSize(sl.len()));
        }
        if sl[0] & 1 == 0 {
            return Err(P2mrError::InvalidControlByte(sl[0]));
        }

        let leaf_version = LeafVersion::from_consensus(sl[0] & TAPROOT_LEAF_MASK)
            .map_err(|_| P2mrError::InvalidTaprootLeafVersion(sl[0] & TAPROOT_LEAF_MASK))?;
        let branch = &sl[P2MR_CONTROL_BASE_SIZE..];
        let merkle_branch = TaprootMerkleBranch::decode(branch).map_err(|_| {
            P2mrError::InvalidMerkleTreeDepth(branch.len() / TAPROOT_CONTROL_NODE_SIZE)
        })?;
        Ok(Self { leaf_version, merkle_branch })
    }

    /// Returns the size of control block. Faster and more efficient than calling
    /// `Self::serialize().len()`. Can be handy for fee estimation.
    pub fn size(&self) -> usize {
        P2MR_CONTROL_BASE_SIZE + TAPROOT_CONTROL_NODE_SIZE * self.merkle_branch.len()
    }

    /// Serializes to a writer.
    ///
    /// # Returns
    ///
    /// The number of bytes written to the writer.
    ///
    /// # Errors
    ///
    /// If an I/O error occurs while writing to the underlying writer.
    pub fn encode<W: Write + ?Sized>(&self, writer: &mut W) -> io::Result<usize> {
        let first_byte: u8 = 1 | self.leaf_version.to_consensus();
        writer.write_all(&[first_byte])?;
        self.merkle_branch.encode(writer)?;
        Ok(self.size())
    }

    /// Serializes the control block.
    ///
    /// This would be required when using [`ControlBlock`] as a witness element while spending an
    /// output via script path. This serialization does not include the [`bitcoin::VarInt`] prefix
    /// that would be applied when encoding this element as a witness.
    #[allow(clippy::missing_panics_doc)]
    pub fn serialize(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.size());
        self.encode(&mut buf).expect("writers don't error");
        buf
    }

    /// Verifies that a control block is correct proof for a given Merkle root and script.
    ///
    /// Only checks that script is contained inside the taptree described by Merkle root. Full
    /// verification must also execute the script with witness data.
    pub fn verify_p2mr_commitment(&self, merkle_root: TapNodeHash, script: &Script) -> bool {
        // compute the script hash
        // Initially the curr_hash is the leaf hash
        let mut curr_hash = TapNodeHash::from_script(script, self.leaf_version);
        // Verify the proof
        for elem in &self.merkle_branch {
            // Recalculate the curr hash as parent hash
            curr_hash = TapNodeHash::from_node_hashes(curr_hash, *elem);
        }
        curr_hash == merkle_root
    }
}

/// Detailed error type for P2MR control blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum P2mrError {
    /// Merkle tree depth must not be more than 128.
    InvalidMerkleTreeDepth(usize),
    /// The last bit of tapleaf version must be zero.
    InvalidTaprootLeafVersion(u8),
    /// Invalid control block size.
    InvalidControlBlockSize(usize),
    /// The last bit of the control byte must be one.
    InvalidControlByte(u8),
}

impl From<Infallible> for P2mrError {
    fn from(never: Infallible) -> Self { match never {} }
}

impl fmt::Display for P2mrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::InvalidMerkleTreeDepth(d) => write!(
                f,
                "Merkle tree depth({}) must be less than {}",
                d, TAPROOT_CONTROL_MAX_NODE_COUNT
            ),
            Self::InvalidTaprootLeafVersion(v) => {
                write!(f, "leaf version({}) must have the least significant bit 0", v)
            }
            Self::InvalidControlBlockSize(sz) => write!(
                f,
                "control block size({}) must be of the form 1 + 32*m where 0 <= m <= {} ",
                sz, TAPROOT_CONTROL_MAX_NODE_COUNT
            ),
            Self::InvalidControlByte(b) => {
                write!(f, "control byte({}) must have the least significant bit 1", b)
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for P2mrError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidMerkleTreeDepth(_)
            | Self::InvalidTaprootLeafVersion(_)
            | Self::InvalidControlBlockSize(_)
            | Self::InvalidControlByte(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use bitcoin::hashes::{Hash, HashEngine};
    use bitcoin::hex::{DisplayHex, FromHex};
    use bitcoin::key::UntweakedPublicKey;
    use bitcoin::secp256k1::Secp256k1;
    use bitcoin::taproot::TaprootBuilder;
    use bitcoin::ScriptBuf;

    use super::*;

    fn control_block_bytes(first_byte: u8, len: usize) -> Vec<u8> {
        let mut sl = vec![0xab; len];
        if let Some(first) = sl.first_mut() {
            *first = first_byte;
        }
        sl
    }

    #[test]
    fn control_block_decode_size() {
        for len in 0..=4130 {
            let sl = control_block_bytes(0xc1, len);
            let result = ControlBlock::decode(&sl);
            if len % 32 == 1 && len <= 4097 {
                let control_block = result.unwrap();
                assert_eq!(control_block.leaf_version, LeafVersion::TapScript);
                assert_eq!(control_block.merkle_branch.len(), len / 32);
                assert_eq!(control_block.size(), len);
                assert_eq!(control_block.serialize(), sl);
            } else if len % 32 == 1 {
                assert_eq!(result, Err(P2mrError::InvalidMerkleTreeDepth(len / 32)));
            } else {
                assert_eq!(result, Err(P2mrError::InvalidControlBlockSize(len)));
            }
        }
    }

    #[test]
    fn control_block_decode_size_boundaries() {
        let decode = |len| ControlBlock::decode(&control_block_bytes(0xc1, len));

        assert_eq!(P2MR_CONTROL_BASE_SIZE, 1);
        assert_eq!(P2MR_CONTROL_MAX_SIZE, 4097);

        assert_eq!(decode(0), Err(P2mrError::InvalidControlBlockSize(0)));
        assert_eq!(decode(1).unwrap().merkle_branch.len(), 0);
        assert_eq!(decode(2), Err(P2mrError::InvalidControlBlockSize(2)));
        assert_eq!(decode(32), Err(P2mrError::InvalidControlBlockSize(32)));
        assert_eq!(decode(33).unwrap().merkle_branch.len(), 1);
        assert_eq!(decode(34), Err(P2mrError::InvalidControlBlockSize(34)));
        assert_eq!(decode(4096), Err(P2mrError::InvalidControlBlockSize(4096)));
        assert_eq!(decode(4097).unwrap().merkle_branch.len(), 128);
        assert_eq!(decode(4098), Err(P2mrError::InvalidControlBlockSize(4098)));
        assert_eq!(decode(4129), Err(P2mrError::InvalidMerkleTreeDepth(129)));
        assert_eq!(decode(4130), Err(P2mrError::InvalidControlBlockSize(4130)));
    }

    #[test]
    fn control_block_decode_first_byte() {
        for first_byte in 0..=u8::MAX {
            for len in [1, 33] {
                let sl = control_block_bytes(first_byte, len);
                let result = ControlBlock::decode(&sl);
                if first_byte & 1 == 0 {
                    assert_eq!(result, Err(P2mrError::InvalidControlByte(first_byte)));
                } else if first_byte == 0x51 {
                    assert_eq!(result, Err(P2mrError::InvalidTaprootLeafVersion(0x50)));
                } else {
                    let control_block = result.unwrap();
                    assert_eq!(control_block.leaf_version.to_consensus(), first_byte & 0xfe);
                    assert_eq!(control_block.serialize(), sl);
                }
            }
        }
    }

    #[test]
    fn control_block_decode_refusal_order() {
        assert_eq!(ControlBlock::decode(&[0xc0, 0xab]), Err(P2mrError::InvalidControlBlockSize(2)));
        assert_eq!(ControlBlock::decode(&[0x50]), Err(P2mrError::InvalidControlByte(0x50)));
        assert_eq!(
            ControlBlock::decode(&control_block_bytes(0xc0, 4129)),
            Err(P2mrError::InvalidControlByte(0xc0))
        );
        assert_eq!(
            ControlBlock::decode(&control_block_bytes(0x51, 4129)),
            Err(P2mrError::InvalidTaprootLeafVersion(0x50))
        );
    }

    #[test]
    fn control_block_round_trip() {
        let hash1 = TapNodeHash::from_byte_array([0x01; 32]);
        let hash2 = TapNodeHash::from_byte_array([0x02; 32]);
        let future = LeafVersion::from_consensus(0xfa).unwrap();

        for leaf_version in [LeafVersion::TapScript, future] {
            for branch in [vec![], vec![hash1], vec![hash1, hash2], vec![hash2; 128]] {
                let control_block = ControlBlock {
                    leaf_version,
                    merkle_branch: TaprootMerkleBranch::try_from(branch).unwrap(),
                };
                let serialized = control_block.serialize();
                assert_eq!(serialized[0], leaf_version.to_consensus() | 1);
                assert_eq!(serialized.len(), control_block.size());

                let mut encoded = Vec::new();
                assert_eq!(control_block.encode(&mut encoded).unwrap(), control_block.size());
                assert_eq!(encoded, serialized);

                assert_eq!(ControlBlock::decode(&serialized).unwrap(), control_block);
            }
        }
    }

    fn verify_p2mr_commitments(out_spk_hex: &str, script_hex: &str, control_block_hex: &str) {
        let merkle_root = TapNodeHash::from_str(&out_spk_hex[4..]).unwrap();
        let script = ScriptBuf::from_hex(script_hex).unwrap();
        let control_block =
            ControlBlock::decode(&Vec::<u8>::from_hex(control_block_hex).unwrap()).unwrap();
        assert_eq!(control_block_hex, control_block.serialize().to_lower_hex_string());
        assert!(control_block.verify_p2mr_commitment(merkle_root, &script));
    }

    #[test]
    fn control_block_verify() {
        // test vectors from the BIP-0360 construction vectors p2mr_single_leaf_script_tree,
        // p2mr_different_version_leaves and p2mr_three_leaf_complex
        verify_p2mr_commitments(
            "5220c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b",
            "20b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007ac",
            "c1",
        );
        verify_p2mr_commitments(
            "52206c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef",
            "20387671353e273264c495656e27e39ba899ea8fee3bb69fb2a680e22093447d48ac",
            "c1f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a",
        );
        verify_p2mr_commitments(
            "52206c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef",
            "06424950333431",
            "fb8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7",
        );
        verify_p2mr_commitments(
            "5220ccbd66c6f7e8fdab47b3a486f59d28262be857f30d4773f2d5ea47f7761ce0e2",
            "2072ea6adcf1d371dea8fba1035a09f3d24ed5a059799bae114084130ee5898e69ac",
            "c1ffe578e9ea769027e4f5a3de40732f75a88a6353a09d767ddeb66accef85e553",
        );
        verify_p2mr_commitments(
            "5220ccbd66c6f7e8fdab47b3a486f59d28262be857f30d4773f2d5ea47f7761ce0e2",
            "202352d137f2f3ab38d1eaa976758873377fa5ebb817372c71e2c542313d4abda8ac",
            "c19e31407bffa15fefbf5090b149d53959ecdf3f62b1246780238c24501d5ceaf62645a02e0aac1fe69d69755733a9b7621b694bb5b5cde2bbfc94066ed62b9817",
        );
        verify_p2mr_commitments(
            "5220ccbd66c6f7e8fdab47b3a486f59d28262be857f30d4773f2d5ea47f7761ce0e2",
            "207337c0dd4253cb86f2c43a2351aadd82cccb12a172cd120452b9bb8324f2186aac",
            "c1ba982a91d4fc552163cb1c0da03676102d5b7a014304c01f0c77b2b8e888de1c2645a02e0aac1fe69d69755733a9b7621b694bb5b5cde2bbfc94066ed62b9817",
        );
    }

    #[test]
    fn control_block_verify_false() {
        // The second leaf of the BIP-0360 construction vector p2mr_three_leaf_complex.
        let merkle_root = TapNodeHash::from_str(
            "ccbd66c6f7e8fdab47b3a486f59d28262be857f30d4773f2d5ea47f7761ce0e2",
        )
        .unwrap();
        let script = ScriptBuf::from_hex(
            "202352d137f2f3ab38d1eaa976758873377fa5ebb817372c71e2c542313d4abda8ac",
        )
        .unwrap();
        let serialized = Vec::<u8>::from_hex("c19e31407bffa15fefbf5090b149d53959ecdf3f62b1246780238c24501d5ceaf62645a02e0aac1fe69d69755733a9b7621b694bb5b5cde2bbfc94066ed62b9817").unwrap();
        let control_block = ControlBlock::decode(&serialized).unwrap();
        assert!(control_block.verify_p2mr_commitment(merkle_root, &script));

        for bit in 0..256 {
            let mut wrong_root = merkle_root.to_byte_array();
            wrong_root[bit / 8] ^= 1 << (bit % 8);
            let wrong_root = TapNodeHash::from_byte_array(wrong_root);
            assert!(!control_block.verify_p2mr_commitment(wrong_root, &script));
        }
        let leaf_hash = TapNodeHash::from_script(&script, LeafVersion::TapScript);
        assert!(!control_block.verify_p2mr_commitment(leaf_hash, &script));
        let subtree_root = TapNodeHash::from_str(
            "ffe578e9ea769027e4f5a3de40732f75a88a6353a09d767ddeb66accef85e553",
        )
        .unwrap();
        assert!(!control_block.verify_p2mr_commitment(subtree_root, &script));

        for bit in 8..serialized.len() * 8 {
            let mut wrong_path = serialized.clone();
            wrong_path[bit / 8] ^= 1 << (bit % 8);
            let wrong_path = ControlBlock::decode(&wrong_path).unwrap();
            assert!(!wrong_path.verify_p2mr_commitment(merkle_root, &script));
        }

        let mut other_version = control_block.clone();
        other_version.leaf_version = LeafVersion::from_consensus(0xfa).unwrap();
        assert!(!other_version.verify_p2mr_commitment(merkle_root, &script));

        let other_script = ScriptBuf::from_hex(
            "207337c0dd4253cb86f2c43a2351aadd82cccb12a172cd120452b9bb8324f2186aac",
        )
        .unwrap();
        assert!(!control_block.verify_p2mr_commitment(merkle_root, &other_script));
    }

    #[test]
    fn control_block_verify_node_order() {
        // The BIP-0360 construction vector p2mr_two_leaf_same_version, whose first leaf hash is
        // greater than its sibling, so its sibling is hashed first.
        let script_0 = ScriptBuf::from_hex(
            "2044b178d64c32c4a05cc4f4d1407268f764c940d20ce97abfd44db5c3592b72fdac",
        )
        .unwrap();
        let script_1 = ScriptBuf::from_hex("07546170726f6f74").unwrap();
        let hash_0 = TapNodeHash::from_script(&script_0, LeafVersion::TapScript);
        let hash_1 = TapNodeHash::from_script(&script_1, LeafVersion::TapScript);
        assert!(hash_1 < hash_0);

        let branch_hash = |first: TapNodeHash, second: TapNodeHash| {
            let mut eng = TapNodeHash::engine();
            eng.input(first.as_ref());
            eng.input(second.as_ref());
            TapNodeHash::from_engine(eng)
        };
        let merkle_root = branch_hash(hash_1, hash_0);
        assert_eq!(
            merkle_root.to_string(),
            "ab179431c28d3b68fb798957faf5497d69c883c6fb1e1cd9f81483d87bac90cc"
        );
        let unsorted_root = branch_hash(hash_0, hash_1);

        let control_block_0 = ControlBlock {
            leaf_version: LeafVersion::TapScript,
            merkle_branch: TaprootMerkleBranch::try_from(vec![hash_1]).unwrap(),
        };
        let control_block_1 = ControlBlock {
            leaf_version: LeafVersion::TapScript,
            merkle_branch: TaprootMerkleBranch::try_from(vec![hash_0]).unwrap(),
        };
        assert!(control_block_0.verify_p2mr_commitment(merkle_root, &script_0));
        assert!(control_block_1.verify_p2mr_commitment(merkle_root, &script_1));
        assert!(!control_block_0.verify_p2mr_commitment(unsorted_root, &script_0));
        assert!(!control_block_1.verify_p2mr_commitment(unsorted_root, &script_1));
    }

    #[test]
    fn control_block_verify_taproot_merkle_root() {
        let secp = Secp256k1::verification_only();
        let internal_key = UntweakedPublicKey::from_str(
            "93c7378d96518a75448821c4f7c8f4bae7ce60f804d03d1f0628dd5dd0f5de51",
        )
        .unwrap();

        // A tree of one leaf at depth 0, and a tree with a leaf at every depth from 1 to 128.
        let one_leaf =
            TaprootBuilder::new().add_leaf(0, ScriptBuf::from_hex("51").unwrap()).unwrap();
        let mut every_depth = TaprootBuilder::new();
        for depth in 1..=128 {
            every_depth = every_depth.add_leaf(depth, ScriptBuf::from_bytes(vec![depth])).unwrap();
        }
        let every_depth = every_depth.add_leaf(128, ScriptBuf::from_bytes(vec![0])).unwrap();

        for (builder, leaf_count) in [(one_leaf, 1), (every_depth, 129)] {
            let tree_info = builder.finalize(&secp, internal_key).unwrap();
            let merkle_root = tree_info.merkle_root().unwrap();
            assert_eq!(tree_info.script_map().len(), leaf_count);

            for ((script, leaf_version), merkle_branches) in tree_info.script_map() {
                for merkle_branch in merkle_branches {
                    let ctrl_block = ControlBlock {
                        leaf_version: *leaf_version,
                        merkle_branch: merkle_branch.clone(),
                    };
                    assert!(ctrl_block.verify_p2mr_commitment(merkle_root, script));
                }
            }
        }
    }
}
