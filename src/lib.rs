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
