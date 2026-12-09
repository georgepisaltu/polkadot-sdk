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

//! Tests of `pallet-custom-tx-tags` through the whole transaction pipeline of this runtime.

use crate::*;
use codec::Encode;
use frame_support::{assert_ok, dispatch::GetDispatchInfo};
use pallet_custom_tx_tags::{
	runtime_api::runtime_decl_for_custom_tx_tags_api::CustomTxTagsApiV1,
	CustomTxTags as TagsExtension, Requirement,
};
use sp_keyring::Sr25519Keyring::{self, Alice, Bob};
use sp_runtime::{
	traits::{Applyable, Checkable},
	transaction_validity::{InvalidTransaction, TransactionValidityError},
};

fn new_test_ext() -> sp_io::TestExternalities {
	let mut ext: sp_io::TestExternalities =
		RuntimeGenesisConfig::default().build_storage().unwrap().into();
	ext.execute_with(|| {
		System::set_block_number(1);
		for who in [Alice, Bob] {
			let data = pallet_balances::AccountData { free: 1_000 * DOLLARS, ..Default::default() };
			let account = frame_system::AccountInfo { providers: 1, data, ..Default::default() };
			frame_system::Account::<Runtime>::insert(who.to_account_id(), account);
		}
	});
	ext
}

fn remark(byte: u8) -> RuntimeCall {
	frame_system::Call::remark { remark: vec![byte] }.into()
}

/// A transaction signed by `who`, the first one of its account.
fn transaction(
	who: Sr25519Keyring,
	call: RuntimeCall,
	tags: TagsExtension<Runtime>,
) -> UncheckedExtrinsic {
	let tx_ext: TxExtension = (
		(frame_system::AuthorizeCall::new(), tags),
		frame_system::CheckNonZeroSender::new(),
		frame_system::CheckSpecVersion::new(),
		frame_system::CheckTxVersion::new(),
		frame_system::CheckGenesis::new(),
		frame_system::CheckEra::from(Era::Immortal),
		frame_system::CheckNonce::from(0),
		frame_system::CheckWeight::new(),
		pallet_skip_feeless_payment::SkipCheckIfFeeless::from(
			pallet_asset_conversion_tx_payment::ChargeAssetTxPayment::from(0, None),
		),
		frame_metadata_hash_extension::CheckMetadataHash::new(false),
		pallet_revive::evm::tx_extension::SetOrigin::default(),
		frame_system::WeightReclaim::new(),
	);
	let payload = SignedPayload::new(call, tx_ext).unwrap();
	let signature = payload.using_encoded(|payload| who.sign(payload));
	let (call, tx_ext, _) = payload.deconstruct();
	generic::UncheckedExtrinsic::new_signed(
		call,
		Indices::unlookup(who.to_account_id()),
		signature.into(),
		tx_ext,
	)
	.into()
}

fn validate(xt: &UncheckedExtrinsic) -> TransactionValidity {
	Executive::validate_transaction(TransactionSource::External, xt.clone(), Default::default())
}

fn apply(xt: UncheckedExtrinsic) -> Result<(), TransactionValidityError> {
	let len = xt.encoded_size();
	let checked = xt.check(&frame_system::ChainContext::<Runtime>::default())?;
	let info = checked.get_dispatch_info();
	let result = Applyable::apply::<Runtime>(checked, &info, len)?;
	assert_ok!(result);
	Ok(())
}

#[test]
fn transaction_is_ordered_after_another_one() {
	new_test_ext().execute_with(|| {
		let first = transaction(Alice, remark(0), TagsExtension::new_enabled(None));
		let first_tag = Runtime::tag(first.clone(), Default::default()).unwrap();
		let first_pool_tag = CustomTxTags::pool_tag(&first_tag);
		let second = transaction(
			Bob,
			remark(1),
			TagsExtension::new_enabled(Some(Requirement { tag: first_tag, expiry: 10 })),
		);

		// The tag comes on top of the one of the nonce.
		let validity = validate(&first).unwrap();
		assert_eq!(
			validity.provides,
			vec![first_pool_tag.clone(), (Alice.to_account_id(), 0u32).encode()]
		);
		assert!(validity.requires.is_empty());
		assert_eq!(validate(&second).unwrap().requires, vec![first_pool_tag]);

		assert_eq!(apply(second.clone()), Err(InvalidTransaction::Future.into()));
		assert_ok!(apply(first.clone()));
		assert!(CustomTxTags::is_recorded(&first_tag));
		assert!(validate(&second).unwrap().requires.is_empty());
		assert_ok!(apply(second));

		// The tag of an included transaction can still be asked for.
		assert_eq!(Runtime::tag(first, Default::default()), Some(first_tag));
	});
}

#[test]
fn transaction_without_tags_has_no_tag() {
	new_test_ext().execute_with(|| {
		let xt = transaction(Alice, remark(0), TagsExtension::new_disabled());

		assert_eq!(Runtime::tag(xt.clone(), Default::default()), None);
		assert_eq!(validate(&xt).unwrap().provides, vec![(Alice.to_account_id(), 0u32).encode()]);
		assert_ok!(apply(xt));
		assert_eq!(pallet_custom_tx_tags::QueueTail::<Runtime>::get(), 0);
	});
}
