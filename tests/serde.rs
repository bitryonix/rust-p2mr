// SPDX-License-Identifier: CC0-1.0

//! Regression tests for the types that implement `serde::Serialize`.
//!
//! If you find a type defined in `rust-p2mr` that implements `Serialize` and does _not_ have a
//! regression test please add it.

// In tests below `decode` is consensus decode while `serialize` is serde serialize, that is why we
// have two different serialized data files for tests that use binary serialized input.
//
// To create a file with the expected serialized data do something like:
//
//  use std::fs::File;
//  use std::io::Write;
//  let block = ControlBlock::decode(&Vec::<u8>::from_hex(s.trim()).unwrap()).unwrap();
//  let got = serialize(&block).unwrap();
//  let mut file = File::create("/tmp/p2mr_control_block_bincode").unwrap();
//  file.write_all(&got).unwrap();

#![cfg(feature = "serde")]

use bincode::serialize;
use bitcoin::hex::FromHex;
use p2mr::ControlBlock;

#[test]
fn serde_regression_p2mr_control_block() {
    let s = include_str!("data/serde/p2mr_control_block_hex");
    let block = ControlBlock::decode(&Vec::<u8>::from_hex(s.trim()).unwrap()).unwrap();
    let got = serialize(&block).unwrap();

    let want = include_bytes!("data/serde/p2mr_control_block_bincode") as &[_];
    assert_eq!(got, want);
}
