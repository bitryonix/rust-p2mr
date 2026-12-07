// SPDX-License-Identifier: CC0-1.0

use bitcoin::hashes::Hash as _;
use bitcoin::opcodes::all::OP_PUSHBYTES_32;
use bitcoin::taproot::TapNodeHash;
use bitcoin::{Script, ScriptBuf, WitnessProgram, WitnessVersion};

/// Extension functionality for the [`Script`] type.
pub trait ScriptExt: sealed::Sealed {
    /// Computes P2MR output with a single script spending path equal to the current script,
    /// assuming that the script is a Tapscript.
    fn to_p2mr(&self) -> ScriptBuf;

    /// Checks whether a script pubkey is a P2MR output.
    fn is_p2mr(&self) -> bool;
}

impl ScriptExt for Script {
    #[inline]
    fn to_p2mr(&self) -> ScriptBuf {
        let leaf_hash = self.tapscript_leaf_hash();
        let merkle_root = TapNodeHash::from(leaf_hash);
        ScriptBuf::new_p2mr(merkle_root)
    }

    #[inline]
    fn is_p2mr(&self) -> bool {
        self.len() == 34
            && self.witness_version() == Some(WitnessVersion::V2)
            && self.as_bytes()[1] == OP_PUSHBYTES_32.to_u8()
    }
}

/// Extension functionality for the [`ScriptBuf`] type.
pub trait ScriptBufExt: sealed::Sealed {
    /// Generates P2MR for script spending path using a script tree Merkle root.
    fn new_p2mr(merkle_root: TapNodeHash) -> Self;
}

impl ScriptBufExt for ScriptBuf {
    fn new_p2mr(merkle_root: TapNodeHash) -> Self {
        Self::new_witness_program(&WitnessProgram::p2mr(merkle_root))
    }
}

/// Extension functionality for the [`WitnessProgram`] type.
pub trait WitnessProgramExt: sealed::Sealed {
    /// Creates a [`WitnessProgram`] from `merkle_root` for a P2MR output.
    fn p2mr(merkle_root: TapNodeHash) -> Self;

    /// Returns true if this witness program is for a P2MR output.
    fn is_p2mr(&self) -> bool;
}

impl WitnessProgramExt for WitnessProgram {
    fn p2mr(merkle_root: TapNodeHash) -> Self {
        Self::new(WitnessVersion::V2, merkle_root.as_byte_array())
            .expect("32 bytes is a valid witness program length")
    }

    fn is_p2mr(&self) -> bool { self.version() == WitnessVersion::V2 && self.program().len() == 32 }
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Script {}
    impl Sealed for super::ScriptBuf {}
    impl Sealed for super::WitnessProgram {}
}

#[cfg(test)]
mod tests {
    use core::str::FromStr;

    use bitcoin::hashes::Hash;
    use bitcoin::opcodes::all::OP_PUSHNUM_2;
    use bitcoin::taproot::LeafVersion;

    use super::*;

    // The Merkle root of the BIP-0360 construction vector p2mr_single_leaf_script_tree.
    fn single_leaf_merkle_root() -> TapNodeHash {
        TapNodeHash::from_str("c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b")
            .unwrap()
    }

    #[test]
    fn script_new_p2mr() {
        let script_pubkey = ScriptBuf::new_p2mr(single_leaf_merkle_root());
        assert_eq!(
            script_pubkey,
            ScriptBuf::from_hex(
                "5220c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b"
            )
            .unwrap()
        );
        assert_eq!(
            script_pubkey.to_asm_string(),
            "OP_PUSHNUM_2 OP_PUSHBYTES_32 c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b"
        );
        assert_eq!(script_pubkey.len(), 34);
        assert_eq!(script_pubkey.witness_version(), Some(WitnessVersion::V2));
        assert!(script_pubkey.is_p2mr());
        assert!(!script_pubkey.is_p2tr());
    }

    #[test]
    fn script_to_p2mr() {
        // The leaf script of the BIP-0360 construction vector p2mr_single_leaf_script_tree.
        let script = ScriptBuf::from_hex(
            "20b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007ac",
        )
        .unwrap();
        let merkle_root = TapNodeHash::from_script(&script, LeafVersion::TapScript);
        assert_eq!(merkle_root, single_leaf_merkle_root());
        assert_eq!(script.to_p2mr(), ScriptBuf::new_p2mr(merkle_root));
    }

    #[test]
    fn script_is_p2mr() {
        let merkle_root = single_leaf_merkle_root();
        let p2mr = ScriptBuf::new_p2mr(merkle_root);
        assert!(p2mr.is_p2mr());

        // The same program under witness version 1 is P2TR.
        let p2tr = ScriptBuf::new_witness_program(
            &WitnessProgram::new(WitnessVersion::V1, merkle_root.as_byte_array()).unwrap(),
        );
        assert!(p2tr.is_p2tr());
        assert!(!p2tr.is_p2mr());

        for len in 2..=40 {
            let program = WitnessProgram::new(WitnessVersion::V2, &vec![0xab; len]).unwrap();
            assert_eq!(ScriptBuf::new_witness_program(&program).is_p2mr(), len == 32);
        }

        for first_byte in 0..=u8::MAX {
            for second_byte in 0..=u8::MAX {
                let mut bytes = p2mr.to_bytes();
                bytes[0] = first_byte;
                bytes[1] = second_byte;
                assert_eq!(
                    ScriptBuf::from_bytes(bytes).is_p2mr(),
                    first_byte == OP_PUSHNUM_2.to_u8() && second_byte == OP_PUSHBYTES_32.to_u8()
                );
            }
        }

        let mut longer = p2mr.to_bytes();
        longer.push(0xab);
        assert!(!ScriptBuf::from_bytes(longer).is_p2mr());
        assert!(!ScriptBuf::from_bytes(p2mr.as_bytes()[..33].to_vec()).is_p2mr());
        assert!(!ScriptBuf::new().is_p2mr());
    }

    #[test]
    fn witness_program_p2mr() {
        let merkle_root = single_leaf_merkle_root();
        let program = WitnessProgram::p2mr(merkle_root);
        assert_eq!(program.version(), WitnessVersion::V2);
        assert_eq!(program.program().as_bytes(), merkle_root.as_byte_array());
        assert!(program.is_p2mr());
        assert!(!program.is_p2tr());

        assert_eq!(
            WitnessProgram::new(WitnessVersion::V2, program.program().as_bytes()),
            Ok(program)
        );
        assert_eq!(TapNodeHash::from_slice(program.program().as_bytes()), Ok(merkle_root));

        let script_pubkey = ScriptBuf::new_witness_program(&program);
        assert_eq!(script_pubkey, ScriptBuf::new_p2mr(merkle_root));
        let version = script_pubkey.witness_version().unwrap();
        assert_eq!(WitnessProgram::new(version, &script_pubkey.as_bytes()[2..]), Ok(program));
    }

    #[test]
    fn witness_program_is_p2mr() {
        let merkle_root = single_leaf_merkle_root();
        for version in 0..=16_u8 {
            let version = WitnessVersion::try_from(version).unwrap();
            let program = WitnessProgram::new(version, merkle_root.as_byte_array()).unwrap();
            assert_eq!(program.is_p2mr(), version == WitnessVersion::V2);
        }

        for len in 2..=40 {
            let program = WitnessProgram::new(WitnessVersion::V2, &vec![0xab; len]).unwrap();
            assert_eq!(program.is_p2mr(), len == 32);
        }
    }
}
