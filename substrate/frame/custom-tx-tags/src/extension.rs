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

//! The [`CustomTxTags`] transaction extension.

use crate::{BlockNumberOf, Config, Pallet, RuntimeCallOf, WeightInfo};
use alloc::vec;
use codec::{Decode, DecodeWithMemTracking, Encode};
use frame_support::{
	pallet_prelude::TransactionSource,
	traits::{Get, OriginTrait},
	CloneNoBound, DebugNoBound, EqNoBound, PartialEqNoBound,
};
use scale_info::TypeInfo;
use sp_runtime::{
	traits::{
		AsTransactionAuthorizedOrigin, BlockNumberProvider, DispatchInfoOf, DispatchOriginOf,
		Implication, Saturating, TransactionExtension, ValidateResult,
	},
	transaction_validity::{InvalidTransaction, TransactionValidityError, ValidTransaction},
	Weight,
};

/// [`InvalidTransaction::Custom`] code of a requirement which expires further ahead than
/// [`Config::TagLifetime`].
pub const EXPIRY_TOO_FAR: u8 = 0;

/// The transaction another transaction must come after.
#[derive(
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	CloneNoBound,
	EqNoBound,
	PartialEqNoBound,
	DebugNoBound,
)]
#[scale_info(skip_type_params(T))]
pub struct Requirement<T: Config> {
	/// The tag of the transaction to come after.
	pub tag: T::Hash,
	/// The block, counted by [`Config::BlockNumberProvider`], from which the requirement is
	/// ignored. It is at most [`Config::TagLifetime`] blocks ahead.
	pub expiry: BlockNumberOf<T>,
}

impl<T: Config> Requirement<T> {
	/// Whether the requirement still holds the transaction back at block `now`.
	fn is_pending(&self, now: BlockNumberOf<T>) -> bool {
		now < self.expiry && !Pallet::<T>::is_recorded(&self.tag)
	}
}

/// Extension which, if enabled, gives the transaction a tag and optionally orders it after the
/// transaction with another tag. See the [crate documentation](crate).
///
/// It must be placed after the extensions which authorize an origin.
#[derive(
	Encode,
	Decode,
	DecodeWithMemTracking,
	TypeInfo,
	CloneNoBound,
	EqNoBound,
	PartialEqNoBound,
	DebugNoBound,
)]
#[scale_info(skip_type_params(T))]
pub enum CustomTxTags<T: Config> {
	/// The extension does nothing.
	Disabled,
	/// The transaction has a tag.
	Enabled {
		/// The transaction this one must come after, if any.
		require: Option<Requirement<T>>,
	},
}

impl<T: Config> Default for CustomTxTags<T> {
	fn default() -> Self {
		Self::Disabled
	}
}

impl<T: Config> CustomTxTags<T> {
	/// Create a new extension instance which does nothing.
	pub fn new_disabled() -> Self {
		Self::Disabled
	}

	/// Create a new extension instance which gives the transaction a tag and optionally orders
	/// it after another transaction.
	pub fn new_enabled(require: Option<Requirement<T>>) -> Self {
		Self::Enabled { require }
	}
}

impl<T: Config> TransactionExtension<RuntimeCallOf<T>> for CustomTxTags<T>
where
	T::RuntimeOrigin: AsTransactionAuthorizedOrigin,
{
	const IDENTIFIER: &'static str = "CustomTxTags";
	type Implicit = ();
	/// The tag of the transaction, if the extension is enabled.
	type Val = Option<T::Hash>;
	type Pre = ();

	fn weight(&self, _call: &RuntimeCallOf<T>) -> Weight {
		match self {
			Self::Disabled => Weight::zero(),
			Self::Enabled { require: None } => T::WeightInfo::tag(),
			Self::Enabled { require: Some(_) } => T::WeightInfo::tag_with_requirement(),
		}
	}

	fn validate(
		&self,
		origin: DispatchOriginOf<RuntimeCallOf<T>>,
		_call: &RuntimeCallOf<T>,
		_info: &DispatchInfoOf<RuntimeCallOf<T>>,
		_len: usize,
		_self_implicit: Self::Implicit,
		inherited_implication: &impl Implication,
		_source: TransactionSource,
	) -> ValidateResult<Self::Val, RuntimeCallOf<T>> {
		let Self::Enabled { require } = self else {
			return Ok((ValidTransaction::default(), None, origin));
		};

		// The origin is what tells apart the transactions of different submitters.
		if !origin.is_transaction_authorized() {
			return Err(InvalidTransaction::UnknownOrigin.into());
		}

		let tag = Pallet::<T>::tag_of(origin.caller(), self, inherited_implication);
		Pallet::<T>::report_tag(&tag);
		if Pallet::<T>::is_recorded(&tag) {
			return Err(InvalidTransaction::Stale.into());
		}

		let mut validity =
			ValidTransaction { provides: vec![Pallet::<T>::pool_tag(&tag)], ..Default::default() };
		if let Some(requirement) = require {
			let now = T::BlockNumberProvider::current_block_number();
			if requirement.expiry > now.saturating_add(T::TagLifetime::get()) {
				return Err(InvalidTransaction::Custom(EXPIRY_TOO_FAR).into());
			}
			// The requirement is dropped once it is met or expired. The transaction pool only
			// remembers for a short time that a tag was provided, so a requirement which is
			// still reported after that would hold the transaction back forever.
			if requirement.is_pending(now) {
				validity.requires.push(Pallet::<T>::pool_tag(&requirement.tag));
			}
		}

		Ok((validity, Some(tag), origin))
	}

	fn prepare(
		self,
		val: Self::Val,
		_origin: &DispatchOriginOf<RuntimeCallOf<T>>,
		_call: &RuntimeCallOf<T>,
		_info: &DispatchInfoOf<RuntimeCallOf<T>>,
		_len: usize,
	) -> Result<Self::Pre, TransactionValidityError> {
		let (Self::Enabled { require }, Some(tag)) = (self, val) else {
			return Ok(());
		};

		let now = T::BlockNumberProvider::current_block_number();
		// The transaction pool is not part of consensus: a block author could include the
		// transaction ahead of the one it must come after.
		if require.is_some_and(|requirement| requirement.is_pending(now)) {
			return Err(InvalidTransaction::Future.into());
		}
		Pallet::<T>::record(tag, now);

		Ok(())
	}
}
