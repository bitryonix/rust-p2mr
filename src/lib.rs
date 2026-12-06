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
    LeafVersion, TaprootMerkleBranch, TAPROOT_CONTROL_MAX_NODE_COUNT, TAPROOT_CONTROL_NODE_SIZE,
    TAPROOT_LEAF_MASK,
};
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
    use bitcoin::hashes::Hash;
    use bitcoin::taproot::TapNodeHash;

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
}
