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

//! Runtime API to get the tag of a transaction.

use codec::Codec;
use sp_runtime::traits::Block as BlockT;

sp_api::decl_runtime_apis! {
	/// Get the tag of a transaction, to order another transaction after it.
	pub trait CustomTxTagsApi<Hash>
	where
		Hash: Codec,
	{
		/// The tag of `tx`, or `None` if its [`CustomTxTags`](crate::CustomTxTags) extension is
		/// disabled or is not reached because an earlier extension rejects the transaction.
		///
		/// `block_hash` is the hash of the block the call is made at, as in the validation of a
		/// transaction for the transaction pool.
		///
		/// A runtime implements it by validating the transaction inside
		/// [`Pallet::capture_tag`](crate::Pallet::capture_tag).
		fn tag(tx: <Block as BlockT>::Extrinsic, block_hash: Block::Hash) -> Option<Hash>;
	}
}
