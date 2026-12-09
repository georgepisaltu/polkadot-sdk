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

//! Tests for the custom transaction tags pallet.

#![cfg(test)]

use crate::{
	extension::EXPIRY_TOO_FAR, mock::*, Call, CustomTxTags, Error, Queue, QueueHead, QueueTail,
	Requirement, Tags, WeightInfo,
};
use codec::{Decode, Encode};
use frame_support::{
	assert_noop, assert_ok,
	dispatch::GetDispatchInfo,
	pallet_prelude::{InvalidTransaction, TransactionSource, TransactionValidityError},
	traits::{Hooks, OriginTrait},
};
use frame_system::{Call as SystemCall, RawOrigin};
use sp_core::{
	offchain::{testing::TestTransactionPoolExt, TransactionPoolExt},
	H256,
};
use sp_runtime::{
	traits::{BadOrigin, BlakeTwo256, DispatchTransaction, Hash, TransactionExtension, Zero},
	transaction_validity::ValidTransaction,
};

fn remark(byte: u8) -> RuntimeCall {
	SystemCall::remark { remark: vec![byte] }.into()
}

fn enabled() -> CustomTxTags<Test> {
	CustomTxTags::new_enabled(None)
}

fn after(tag: H256, expiry: u64) -> CustomTxTags<Test> {
	CustomTxTags::new_enabled(Some(Requirement { tag, expiry }))
}

fn pipeline(ext: CustomTxTags<Test>) -> TxExtension {
	(frame_system::AuthorizeCall::new(), ext)
}

/// Validate, as the transaction pool does, a transaction signed by `who`.
fn validate(
	who: u64,
	call: &RuntimeCall,
	ext: CustomTxTags<Test>,
) -> Result<ValidTransaction, TransactionValidityError> {
	pipeline(ext)
		.validate_only(
			RuntimeOrigin::signed(who),
			call,
			&call.get_dispatch_info(),
			call.encoded_size(),
			TransactionSource::External,
			0,
		)
		.map(|(validity, _, _)| validity)
}

/// Apply, as a block does, a transaction signed by `who`.
fn apply(
	who: u64,
	call: RuntimeCall,
	ext: CustomTxTags<Test>,
) -> Result<(), TransactionValidityError> {
	let info = call.get_dispatch_info();
	let len = call.encoded_size();
	pipeline(ext)
		.dispatch_transaction(RuntimeOrigin::signed(who), call, &info, len, 0)
		.map(|_| ())
}

/// The tag of a transaction signed by `who`.
fn tag_of(who: u64, call: &RuntimeCall, ext: CustomTxTags<Test>) -> H256 {
	CustomTags::capture_tag(|| validate(who, call, ext))
		.1
		.expect("the extension is enabled")
}

/// Validate a sweep transaction from `source`.
fn validate_sweep(
	source: TransactionSource,
	first: u64,
	count: u32,
) -> Result<ValidTransaction, TransactionValidityError> {
	let call: RuntimeCall = Call::sweep { first, count }.into();
	pipeline(CustomTxTags::new_disabled())
		.validate_only(None.into(), &call, &call.get_dispatch_info(), 0, source, 0)
		.map(|(validity, _, _)| validity)
}

/// Record a tag with one transaction per given block, then move to block `now`.
fn record_at(blocks: &[u64], now: u64) -> Vec<H256> {
	let tags = blocks
		.iter()
		.enumerate()
		.map(|(index, block)| {
			System::set_block_number(*block);
			let call = remark(index as u8);
			let tag = tag_of(1, &call, enabled());
			assert_ok!(apply(1, call, enabled()));
			tag
		})
		.collect();
	System::set_block_number(now);
	tags
}

#[test]
fn disabled_extension_does_nothing() {
	new_test_ext().execute_with(|| {
		let call = remark(0);
		let ext = CustomTxTags::<Test>::default();
		assert_eq!(ext, CustomTxTags::Disabled);
		assert!(ext.weight(&call).is_zero());

		let (result, tag) = CustomTags::capture_tag(|| validate(1, &call, ext.clone()));
		assert_eq!(result, Ok(ValidTransaction::default()));
		assert_eq!(tag, None);

		assert_ok!(apply(1, call, ext));
		assert_eq!(QueueTail::<Test>::get(), 0);
		assert_eq!(Tags::<Test>::iter().count(), 0);
	});
}

#[test]
fn enabled_extension_provides_and_records_its_tag() {
	new_test_ext().execute_with(|| {
		let call = remark(0);
		let tag = tag_of(1, &call, enabled());

		let validity = validate(1, &call, enabled()).unwrap();
		assert_eq!(validity.provides, vec![CustomTags::pool_tag(&tag)]);
		assert!(validity.requires.is_empty());
		// Validation alone records nothing.
		assert!(!CustomTags::is_recorded(&tag));

		System::set_block_number(7);
		assert_ok!(apply(1, call, enabled()));
		assert!(CustomTags::is_recorded(&tag));
		assert_eq!(Queue::<Test>::get(0), Some((7, tag)));
		assert_eq!((QueueHead::<Test>::get(), QueueTail::<Test>::get()), (0, 1));
	});
}

#[test]
fn tag_is_built_from_origin_extension_and_implication() {
	new_test_ext().execute_with(|| {
		let call = remark(0);
		let ext = after(H256::repeat_byte(1), 5);
		let caller = RuntimeOrigin::signed(1).into_caller();
		// The inherited implication of the last extension of the pipeline is the extension
		// version and the call.
		let expected =
			BlakeTwo256::hash_of(&(&b"custom-tx-tags"[..], caller, ext.clone(), 0u8, call.clone()));

		assert_eq!(tag_of(1, &call, ext), expected);
	});
}

#[test]
fn tag_differs_with_origin_call_and_requirement() {
	new_test_ext().execute_with(|| {
		let tag = tag_of(1, &remark(0), enabled());

		assert_eq!(tag, tag_of(1, &remark(0), enabled()));
		assert_ne!(tag, tag_of(2, &remark(0), enabled()));
		assert_ne!(tag, tag_of(1, &remark(1), enabled()));
		assert_ne!(tag, tag_of(1, &remark(0), after(H256::zero(), 5)));
		assert_ne!(
			tag_of(1, &remark(0), after(H256::zero(), 4)),
			tag_of(1, &remark(0), after(H256::zero(), 5)),
		);
	});
}

#[test]
fn unauthorized_origin_is_rejected() {
	new_test_ext().execute_with(|| {
		let call = remark(0);
		let info = call.get_dispatch_info();
		// The extension alone, ahead of anything which authorizes an origin.
		let validate = |ext: CustomTxTags<Test>| {
			ext.validate_only(None.into(), &call, &info, 0, TransactionSource::External, 0)
				.map(|_| ())
		};

		assert_eq!(validate(enabled()), Err(InvalidTransaction::UnknownOrigin.into()));
		// A disabled extension leaves the decision to the rest of the pipeline, which here is
		// empty, so nothing authorizes the origin.
		assert_eq!(
			validate(CustomTxTags::new_disabled()),
			Err(InvalidTransaction::UnknownOrigin.into())
		);
		assert_ok!(CustomTxTags::<Test>::new_disabled().validate(
			RawOrigin::None.into(),
			&call,
			&info,
			0,
			(),
			&sp_runtime::traits::TxBaseImplication(()),
			TransactionSource::External,
		));
	});
}

#[test]
fn recorded_tag_makes_the_transaction_stale() {
	new_test_ext().execute_with(|| {
		let call = remark(0);
		assert_ok!(apply(1, call.clone(), enabled()));

		assert_eq!(validate(1, &call, enabled()), Err(InvalidTransaction::Stale.into()));
		assert_eq!(apply(1, call.clone(), enabled()), Err(InvalidTransaction::Stale.into()));
		// The tag is still reported, so it can be read for a transaction already included.
		let (_, tag) = CustomTags::capture_tag(|| validate(1, &call, enabled()));
		assert!(tag.is_some_and(|tag| CustomTags::is_recorded(&tag)));
		// The same transaction without the extension is not affected.
		assert_ok!(apply(1, call, CustomTxTags::new_disabled()));
	});
}

#[test]
fn pending_requirement_holds_the_transaction_back() {
	new_test_ext().execute_with(|| {
		let first = remark(0);
		let first_tag = tag_of(1, &first, enabled());
		let second = remark(1);
		let second_ext = after(first_tag, 6);
		let second_tag = tag_of(2, &second, second_ext.clone());

		// The pool is told to wait for the first transaction.
		let validity = validate(2, &second, second_ext.clone()).unwrap();
		assert_eq!(validity.provides, vec![CustomTags::pool_tag(&second_tag)]);
		assert_eq!(validity.requires, vec![CustomTags::pool_tag(&first_tag)]);
		// A block cannot include it ahead of the first transaction.
		assert_eq!(
			apply(2, second.clone(), second_ext.clone()),
			Err(InvalidTransaction::Future.into())
		);
		assert_eq!(QueueTail::<Test>::get(), 0);

		assert_ok!(apply(1, first, enabled()));

		// The requirement is met and no longer reported, in the same block or any later one.
		assert!(validate(2, &second, second_ext.clone()).unwrap().requires.is_empty());
		System::set_block_number(5);
		assert!(validate(2, &second, second_ext.clone()).unwrap().requires.is_empty());
		assert_ok!(apply(2, second, second_ext));
		assert!(CustomTags::is_recorded(&second_tag));
	});
}

#[test]
fn expired_requirement_is_ignored() {
	new_test_ext().execute_with(|| {
		let call = remark(0);
		let ext = after(H256::repeat_byte(1), 6);

		System::set_block_number(5);
		assert_eq!(validate(2, &call, ext.clone()).unwrap().requires.len(), 1);
		assert_eq!(apply(2, call.clone(), ext.clone()), Err(InvalidTransaction::Future.into()));

		System::set_block_number(6);
		assert!(validate(2, &call, ext.clone()).unwrap().requires.is_empty());
		assert_ok!(apply(2, call, ext));
	});
}

#[test]
fn requirement_cannot_expire_further_than_the_tag_lifetime() {
	new_test_ext().execute_with(|| {
		let call = remark(0);
		let lifetime = TagLifetime::get();
		let too_far = InvalidTransaction::Custom(EXPIRY_TOO_FAR);

		assert_ok!(validate(2, &call, after(H256::zero(), 1 + lifetime)));
		assert_eq!(validate(2, &call, after(H256::zero(), 2 + lifetime)), Err(too_far.into()));
		// The same transaction becomes valid as the expiry gets closer.
		System::set_block_number(2);
		assert_ok!(validate(2, &call, after(H256::zero(), 2 + lifetime)));
	});
}

#[test]
fn transactions_can_be_chained() {
	new_test_ext().execute_with(|| {
		let first_tag = tag_of(1, &remark(0), enabled());
		let second_ext = after(first_tag, 6);
		let second_tag = tag_of(2, &remark(1), second_ext.clone());
		let third_ext = after(second_tag, 6);

		assert_eq!(apply(3, remark(2), third_ext.clone()), Err(InvalidTransaction::Future.into()));
		assert_ok!(apply(1, remark(0), enabled()));
		assert_eq!(apply(3, remark(2), third_ext.clone()), Err(InvalidTransaction::Future.into()));
		assert_ok!(apply(2, remark(1), second_ext));
		assert_ok!(apply(3, remark(2), third_ext));
		assert_eq!(QueueTail::<Test>::get(), 3);
	});
}

#[test]
fn sweep_is_only_authorized_locally_for_the_oldest_expired_tag() {
	new_test_ext().execute_with(|| {
		let lifetime = TagLifetime::get();
		record_at(&[1, 2], 1 + lifetime);

		// Nothing outlived the lifetime yet.
		assert_eq!(
			validate_sweep(TransactionSource::Local, 0, 1),
			Err(InvalidTransaction::Future.into())
		);

		System::set_block_number(2 + lifetime);
		let validity = validate_sweep(TransactionSource::Local, 0, 1).unwrap();
		assert_eq!(validity.priority, SweepPriority::get());
		assert!(!validity.propagate);
		assert_ok!(validate_sweep(TransactionSource::InBlock, 0, MaxSweep::get()));

		assert_eq!(
			validate_sweep(TransactionSource::External, 0, 1),
			Err(InvalidTransaction::Call.into())
		);
		assert_eq!(
			validate_sweep(TransactionSource::Local, 0, 0),
			Err(InvalidTransaction::Call.into())
		);
		assert_eq!(
			validate_sweep(TransactionSource::Local, 0, MaxSweep::get() + 1),
			Err(InvalidTransaction::Call.into())
		);
		assert_eq!(
			validate_sweep(TransactionSource::Local, 1, 1),
			Err(InvalidTransaction::Future.into())
		);

		assert_ok!(CustomTags::sweep(RawOrigin::Authorized.into(), 0, 1));
		assert_eq!(
			validate_sweep(TransactionSource::Local, 0, 1),
			Err(InvalidTransaction::Stale.into())
		);
	});
}

#[test]
fn sweep_removes_expired_tags_in_order() {
	new_test_ext().execute_with(|| {
		let lifetime = TagLifetime::get();
		let tags = record_at(&[1, 1, 2, 3], 2 + lifetime);

		assert_noop!(CustomTags::sweep(RuntimeOrigin::signed(1), 0, 1), BadOrigin);
		assert_noop!(
			CustomTags::sweep(RawOrigin::Authorized.into(), 1, 1),
			Error::<Test>::StaleSweep
		);

		// Only the tags recorded at block 1 outlived the lifetime, whatever the count asked.
		let post_info = CustomTags::sweep(RawOrigin::Authorized.into(), 0, 3).unwrap();
		assert_eq!(post_info.actual_weight, Some(<() as WeightInfo>::sweep(2)));
		assert_eq!(QueueHead::<Test>::get(), 2);
		assert!(!CustomTags::is_recorded(&tags[0]));
		assert!(!CustomTags::is_recorded(&tags[1]));
		assert!(CustomTags::is_recorded(&tags[2]));
		assert_eq!(Queue::<Test>::get(0), None);
		assert_eq!(Queue::<Test>::get(2), Some((2, tags[2])));

		// The count bounds a sweep.
		System::set_block_number(100);
		assert_ok!(CustomTags::sweep(RawOrigin::Authorized.into(), 2, 1));
		assert_eq!(QueueHead::<Test>::get(), 3);
		assert!(!CustomTags::is_recorded(&tags[2]));
		assert!(CustomTags::is_recorded(&tags[3]));
		assert_ok!(CustomTags::sweep(RawOrigin::Authorized.into(), 3, 3));
		assert_eq!((QueueHead::<Test>::get(), QueueTail::<Test>::get()), (4, 4));
		assert_eq!(Tags::<Test>::iter().count(), 0);
		assert_eq!(Queue::<Test>::iter().count(), 0);
	});
}

#[test]
fn swept_tag_can_be_recorded_again() {
	new_test_ext().execute_with(|| {
		record_at(&[1], 2 + TagLifetime::get());
		assert_eq!(validate(1, &remark(0), enabled()), Err(InvalidTransaction::Stale.into()));

		assert_ok!(CustomTags::sweep(RawOrigin::Authorized.into(), 0, 1));
		assert_ok!(apply(1, remark(0), enabled()));
		assert_eq!((QueueHead::<Test>::get(), QueueTail::<Test>::get()), (1, 2));
	});
}

#[test]
fn sweep_transaction_goes_through_the_pipeline() {
	new_test_ext().execute_with(|| {
		record_at(&[1], 2 + TagLifetime::get());
		let call: RuntimeCall = Call::sweep { first: 0, count: 1 }.into();
		let info = call.get_dispatch_info();

		let result = pipeline(CustomTxTags::new_disabled())
			.dispatch_transaction(None.into(), call, &info, 0, 0)
			.unwrap();
		assert_ok!(result);
		assert_eq!(QueueHead::<Test>::get(), 1);
	});
}

#[test]
fn offchain_worker_submits_a_sweep() {
	let (pool, pool_state) = TestTransactionPoolExt::new();
	let mut ext = new_test_ext();
	ext.register_extension(TransactionPoolExt::new(pool));

	ext.execute_with(|| {
		let lifetime = TagLifetime::get();
		record_at(&[1, 1, 1, 1, 2], 1 + lifetime);

		// Nothing to sweep yet.
		CustomTags::offchain_worker(1 + lifetime);
		assert!(pool_state.read().transactions.is_empty());

		System::set_block_number(2 + lifetime);
		CustomTags::offchain_worker(2 + lifetime);
		let transaction = pool_state.write().transactions.pop().unwrap();
		assert!(pool_state.read().transactions.is_empty());
		let transaction = Extrinsic::decode(&mut &transaction[..]).unwrap();
		// Four tags can be swept, a sweep takes three at most.
		assert_eq!(transaction.function, Call::sweep { first: 0, count: MaxSweep::get() }.into());
		assert!(!transaction.is_signed());
		assert_ok!(validate_sweep(TransactionSource::Local, 0, MaxSweep::get()));
	});
}
