// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: Apache-2.0

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// 	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! # Custom transaction tags
//!
//! Lets a transaction ask to be ordered after another transaction. The order is expressed with
//! the `provides` and `requires` tags of the transaction pool and enforced by the runtime.
//!
//! ## Overview
//!
//! The [`CustomTxTags`] transaction extension is disabled by default, and a disabled extension
//! does nothing and weighs nothing. When enabled, it gives the transaction one tag, see
//! [`Pallet::tag_of`]. The tag is recorded on chain when the transaction is included, and the
//! transaction pool is told that the transaction provides it.
//!
//! An enabled extension may also carry one [`Requirement`]: the tag of another transaction and
//! an expiry block. Until the expiry, the transaction is only valid in a block once the required
//! tag is recorded, and the transaction pool is told that it requires that tag. Past the expiry
//! the requirement is ignored, so a transaction must be safe to run without the one it follows.
//!
//! The order holds between two transactions that are both included. It says nothing about the
//! outcome of the first one: its tag is recorded whether its call succeeds or fails.
//!
//! ## Tags
//!
//! A tag is the hash of the origin the extension receives, the data of the extension itself and
//! its inherited implication, which is the call and the data of every extension that follows it
//! in the pipeline. No bytes chosen by the submitter enter a tag on their own, so a tag cannot be
//! made to collide with the tag of another transaction.
//!
//! The extension must be placed after the extensions which authorize an origin, and it rejects
//! a transaction whose origin is not authorized yet. Their data, a signature for example, is not
//! part of the tag, the origin they authorize is. Two transactions with the same origin, the
//! same call and the same data in the following extensions therefore have the same tag. That is
//! the case for an origin which is shared by every submitter, such as
//! [`frame_system::RawOrigin::Authorized`].
//!
//! [`runtime_api::CustomTxTagsApi`] returns the tag of a transaction.
//!
//! ## Lifetime of the records
//!
//! A tag is recorded for [`Config::TagLifetime`] blocks, counted by
//! [`Config::BlockNumberProvider`]. During that time a second transaction with the same tag is
//! rejected. A requirement cannot expire further ahead than that lifetime, which guarantees that
//! a tag recorded after the requirement was written stays recorded until the requirement
//! expires.
//!
//! Records are removed by the [`Pallet::sweep`] call, oldest first. The offchain worker of this
//! pallet submits it as an authorized transaction, which is only accepted from the local node or
//! in a block. Each tag is paid for by the weight of the transaction which records it.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

#[cfg(feature = "runtime-benchmarks")]
mod benchmarking;
pub mod extension;
#[cfg(test)]
mod mock;
pub mod runtime_api;
#[cfg(test)]
mod tests;
pub mod weights;

use alloc::vec::Vec;
use codec::{Decode, Encode};
use frame_support::{
	pallet_prelude::*,
	traits::{Get, OriginTrait},
};
use frame_system::{
	offchain::{CreateAuthorizedTransaction, SubmitTransaction},
	pallet_prelude::*,
};
use sp_runtime::{
	traits::{BlockNumberProvider, Hash, Implication, Saturating},
	transaction_validity::{
		InvalidTransaction, TransactionLongevity, TransactionPriority, TransactionSource,
		TransactionValidityWithRefund, ValidTransaction,
	},
};

pub use extension::{CustomTxTags, Requirement};
pub use pallet::*;
pub use weights::WeightInfo;

const LOG_TARGET: &str = "runtime::custom-tx-tags";

/// Domain separator of the tags, both in their hash and in the transaction pool.
const TAG_PREFIX: &[u8] = b"custom-tx-tags";

/// Number of blocks a sweep transaction stays in the transaction pool.
const SWEEP_LONGEVITY: TransactionLongevity = 8;

/// The block number type of [`Config::BlockNumberProvider`].
pub type BlockNumberOf<T> =
	<<T as Config>::BlockNumberProvider as BlockNumberProvider>::BlockNumber;

/// The call type of the runtime.
pub type RuntimeCallOf<T> = <T as frame_system::Config>::RuntimeCall;

/// The origin type which enters a tag.
pub type PalletsOriginOf<T> =
	<<T as frame_system::Config>::RuntimeOrigin as OriginTrait>::PalletsOrigin;

environmental::environmental!(captured_tag: Option<Vec<u8>>);

#[frame_support::pallet]
pub mod pallet {
	use super::*;

	#[pallet::pallet]
	pub struct Pallet<T>(_);

	#[pallet::config]
	pub trait Config: frame_system::Config + CreateAuthorizedTransaction<Call<Self>> {
		/// The block numbers in which the lifetime of a tag and the expiry of a requirement are
		/// counted. A parachain should use the block number of its relay chain.
		type BlockNumberProvider: BlockNumberProvider<BlockNumber: Send + Sync>;

		/// Number of blocks a tag stays recorded, and the furthest a requirement may expire.
		#[pallet::constant]
		type TagLifetime: Get<BlockNumberOf<Self>>;

		/// Maximum number of tags removed by one [`Pallet::sweep`] call.
		#[pallet::constant]
		type MaxSweep: Get<u32>;

		/// Priority of the [`Pallet::sweep`] transactions in the transaction pool.
		#[pallet::constant]
		type SweepPriority: Get<TransactionPriority>;

		/// Weight information for the extension and the call of this pallet.
		type WeightInfo: WeightInfo;
	}

	/// The recorded tags.
	#[pallet::storage]
	pub type Tags<T: Config> = StorageMap<_, Identity, T::Hash, ()>;

	/// The recorded tags in the order they were recorded, with the block they were recorded at.
	///
	/// The entries are those from [`QueueHead`] up to, but excluding, [`QueueTail`].
	#[pallet::storage]
	pub type Queue<T: Config> = StorageMap<_, Twox64Concat, u64, (BlockNumberOf<T>, T::Hash)>;

	/// Index of the oldest entry of [`Queue`].
	#[pallet::storage]
	pub type QueueHead<T: Config> = StorageValue<_, u64, ValueQuery>;

	/// Index of the next entry of [`Queue`].
	#[pallet::storage]
	pub type QueueTail<T: Config> = StorageValue<_, u64, ValueQuery>;

	#[pallet::error]
	pub enum Error<T> {
		/// The sweep does not start at the oldest recorded tag.
		StaleSweep,
	}

	#[pallet::hooks]
	impl<T: Config> Hooks<BlockNumberFor<T>> for Pallet<T> {
		fn offchain_worker(_: BlockNumberFor<T>) {
			Self::submit_sweep();
		}

		fn integrity_test() {
			assert!(T::MaxSweep::get() > 0, "a sweep must be able to remove a tag");
		}
	}

	#[pallet::call]
	impl<T: Config> Pallet<T> {
		/// Remove up to `count` recorded tags which outlived [`Config::TagLifetime`], starting
		/// with the entry `first` of [`Queue`], which must be the oldest one.
		///
		/// The call is authorized on its own, see [`Pallet::authorize_sweep`].
		#[pallet::call_index(0)]
		#[pallet::authorize(|source, first, count| {
			Self::authorize_sweep(source, *first, *count)
		})]
		#[pallet::weight(T::WeightInfo::sweep(*count))]
		#[pallet::weight_of_authorize(T::WeightInfo::authorize_sweep())]
		pub fn sweep(origin: OriginFor<T>, first: u64, count: u32) -> DispatchResultWithPostInfo {
			ensure_authorized(origin)?;
			ensure!(QueueHead::<T>::get() == first, Error::<T>::StaleSweep);

			let now = T::BlockNumberProvider::current_block_number();
			let mut swept = 0;
			while swept < count {
				let index = first.saturating_add(swept.into());
				match Queue::<T>::get(index) {
					Some((recorded_at, tag)) if Self::is_expired(recorded_at, now) => {
						Queue::<T>::remove(index);
						Tags::<T>::remove(tag);
						swept += 1;
					},
					_ => break,
				}
			}
			QueueHead::<T>::put(first.saturating_add(swept.into()));

			Ok(Some(T::WeightInfo::sweep(swept)).into())
		}
	}
}

impl<T: Config> Pallet<T> {
	/// The tag of a transaction, given what its [`CustomTxTags`] extension receives.
	pub fn tag_of(
		caller: &PalletsOriginOf<T>,
		extension: &CustomTxTags<T>,
		inherited_implication: &impl Implication,
	) -> T::Hash {
		(TAG_PREFIX, caller, extension, inherited_implication).using_encoded(T::Hashing::hash)
	}

	/// The tag given to the transaction pool for `tag`.
	pub fn pool_tag(tag: &T::Hash) -> Vec<u8> {
		(TAG_PREFIX, tag).encode()
	}

	/// Whether `tag` is recorded.
	pub fn is_recorded(tag: &T::Hash) -> bool {
		Tags::<T>::contains_key(tag)
	}

	/// Run `f` and return the tag of the transaction it validated, if any.
	///
	/// This is how [`runtime_api::CustomTxTagsApi`] is implemented: `f` validates a transaction
	/// and the enabled [`CustomTxTags`] extension in it reports its tag.
	pub fn capture_tag<R>(f: impl FnOnce() -> R) -> (R, Option<T::Hash>) {
		let mut captured = None;
		let result = captured_tag::using(&mut captured, f);
		let tag = captured.and_then(|tag| T::Hash::decode(&mut &tag[..]).ok());
		(result, tag)
	}

	/// The validity of a [`Pallet::sweep`] call.
	///
	/// A sweep only comes from the offchain worker of this pallet, so it is restricted to the
	/// local and in-block sources. It must start at the oldest recorded tag, and that tag must
	/// have outlived [`Config::TagLifetime`].
	pub fn authorize_sweep(
		source: TransactionSource,
		first: u64,
		count: u32,
	) -> TransactionValidityWithRefund {
		if !matches!(source, TransactionSource::InBlock | TransactionSource::Local) {
			return Err(InvalidTransaction::Call.into());
		}
		if count == 0 || count > T::MaxSweep::get() {
			return Err(InvalidTransaction::Call.into());
		}
		let head = QueueHead::<T>::get();
		if first < head {
			return Err(InvalidTransaction::Stale.into());
		}
		let now = T::BlockNumberProvider::current_block_number();
		let expired = first == head &&
			Queue::<T>::get(first)
				.is_some_and(|(recorded_at, _)| Self::is_expired(recorded_at, now));
		if !expired {
			return Err(InvalidTransaction::Future.into());
		}

		// Peers validate a gossiped transaction with an external source, which is rejected
		// above, so the transaction is not propagated.
		let validity: ValidTransaction = ValidTransaction::with_tag_prefix("custom-tx-tags-sweep")
			.and_provides(first)
			.priority(T::SweepPriority::get())
			.longevity(SWEEP_LONGEVITY)
			.propagate(false)
			.into();

		Ok((validity, Weight::zero()))
	}

	/// Whether a tag recorded at `recorded_at` outlived [`Config::TagLifetime`] at `now`.
	fn is_expired(recorded_at: BlockNumberOf<T>, now: BlockNumberOf<T>) -> bool {
		now.saturating_sub(recorded_at) > T::TagLifetime::get()
	}

	/// Record `tag` at block `now`.
	pub(crate) fn record(tag: T::Hash, now: BlockNumberOf<T>) {
		let tail = QueueTail::<T>::get();
		Queue::<T>::insert(tail, (now, tag));
		QueueTail::<T>::put(tail.saturating_add(1));
		Tags::<T>::insert(tag, ());
	}

	/// Report `tag` to the caller of [`Pallet::capture_tag`], if there is one.
	pub(crate) fn report_tag(tag: &T::Hash) {
		captured_tag::with(|captured| *captured = Some(tag.encode()));
	}

	/// Submit a [`Pallet::sweep`] transaction if there are tags to remove.
	fn submit_sweep() {
		let now = T::BlockNumberProvider::current_block_number();
		let first = QueueHead::<T>::get();
		let count = (0..T::MaxSweep::get())
			.take_while(|offset| {
				Queue::<T>::get(first.saturating_add((*offset).into()))
					.is_some_and(|(recorded_at, _)| Self::is_expired(recorded_at, now))
			})
			.count() as u32;
		if count == 0 {
			return;
		}

		let call = Call::<T>::sweep { first, count };
		let transaction = T::create_authorized_transaction(call.into());
		// A sweep which is already in the pool is identical to this one and is rejected.
		if SubmitTransaction::<T, Call<T>>::submit_transaction(transaction).is_err() {
			log::debug!(target: LOG_TARGET, "offchain worker: sweep of {count} tags not submitted");
		}
	}
}
