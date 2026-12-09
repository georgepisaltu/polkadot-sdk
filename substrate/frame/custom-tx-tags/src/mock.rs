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

//! Test runtime for the custom transaction tags pallet.

#![cfg(test)]

use crate::{self as pallet_custom_tx_tags, CustomTxTags};
use frame_support::{derive_impl, parameter_types};
use sp_runtime::{
	generic, testing::TestXt, traits::BlakeTwo256, transaction_validity::TransactionPriority,
	BuildStorage,
};

/// The pipeline of the test runtime: an origin is authorized before the tags extension runs.
pub type TxExtension = (frame_system::AuthorizeCall<Test>, CustomTxTags<Test>);
pub type Extrinsic = TestXt<RuntimeCall, TxExtension>;
type Block = generic::Block<generic::Header<u64, BlakeTwo256>, Extrinsic>;

frame_support::construct_runtime!(
	pub enum Test {
		System: frame_system,
		CustomTags: pallet_custom_tx_tags,
	}
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
	type Block = Block;
}

parameter_types! {
	pub const TagLifetime: u64 = 10;
	pub const MaxSweep: u32 = 3;
	pub const SweepPriority: TransactionPriority = TransactionPriority::MAX / 2;
}

impl pallet_custom_tx_tags::Config for Test {
	type BlockNumberProvider = System;
	type TagLifetime = TagLifetime;
	type MaxSweep = MaxSweep;
	type SweepPriority = SweepPriority;
	type WeightInfo = ();
}

impl<LocalCall> frame_system::offchain::CreateTransactionBase<LocalCall> for Test
where
	RuntimeCall: From<LocalCall>,
{
	type RuntimeCall = RuntimeCall;
	type Extrinsic = Extrinsic;
}

impl<LocalCall> frame_system::offchain::CreateTransaction<LocalCall> for Test
where
	RuntimeCall: From<LocalCall>,
{
	type Extension = TxExtension;

	fn create_transaction(call: RuntimeCall, extension: Self::Extension) -> Extrinsic {
		Extrinsic::new_transaction(call, extension)
	}
}

impl<LocalCall> frame_system::offchain::CreateAuthorizedTransaction<LocalCall> for Test
where
	RuntimeCall: From<LocalCall>,
{
	fn create_extension() -> Self::Extension {
		(frame_system::AuthorizeCall::new(), CustomTxTags::new_disabled())
	}
}

pub fn new_test_ext() -> sp_io::TestExternalities {
	let storage = frame_system::GenesisConfig::<Test>::default().build_storage().unwrap();
	let mut ext = sp_io::TestExternalities::new(storage);
	ext.execute_with(|| System::set_block_number(1));
	ext
}
