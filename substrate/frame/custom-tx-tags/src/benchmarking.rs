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

//! Benchmarks for the custom transaction tags pallet.

#![cfg(feature = "runtime-benchmarks")]

use super::*;
use alloc::vec;
use frame_benchmarking::v2::*;
use frame_support::{
	dispatch::{DispatchInfo, GetDispatchInfo, PostDispatchInfo},
	traits::Authorize,
};
use frame_system::{Call as SystemCall, RawOrigin};
use sp_runtime::traits::{
	AsTransactionAuthorizedOrigin, DispatchTransaction, Dispatchable, One, Zero,
};

/// Record `count` tags at block zero and move to the first block at which they can be swept.
fn record_expired_tags<T: Config>(count: u32) {
	for index in 0..count {
		Pallet::<T>::record(T::Hashing::hash_of(&index), Zero::zero());
	}
	T::BlockNumberProvider::set_block_number(T::TagLifetime::get().saturating_add(One::one()));
}

#[benchmarks(where
	RuntimeCallOf<T>: Dispatchable<Info = DispatchInfo, PostInfo = PostDispatchInfo> + GetDispatchInfo,
	T::RuntimeOrigin: AsTransactionAuthorizedOrigin,
)]
mod benchmarks {
	use super::*;

	#[benchmark]
	fn tag() {
		let caller: T::AccountId = whitelisted_caller();
		let call: RuntimeCallOf<T> = SystemCall::remark { remark: vec![] }.into();
		let info = call.get_dispatch_info();
		let ext = CustomTxTags::<T>::new_enabled(None);

		#[block]
		{
			ext.test_run(RawOrigin::Signed(caller).into(), &call, &info, 0, 0, |_| Ok(().into()))
				.unwrap()
				.unwrap();
		}

		assert_eq!(QueueTail::<T>::get(), 1);
	}

	#[benchmark]
	fn tag_with_requirement() {
		let caller: T::AccountId = whitelisted_caller();
		let call: RuntimeCallOf<T> = SystemCall::remark { remark: vec![] }.into();
		let info = call.get_dispatch_info();
		let now = T::BlockNumberProvider::current_block_number();
		// The requirement is met, which is the only way the transaction goes through, and not
		// expired, so that the record of the required tag is read.
		let required = T::Hashing::hash_of(&0u32);
		Pallet::<T>::record(required, now);
		let ext = CustomTxTags::<T>::new_enabled(Some(Requirement {
			tag: required,
			expiry: now.saturating_add(T::TagLifetime::get()),
		}));

		#[block]
		{
			ext.test_run(RawOrigin::Signed(caller).into(), &call, &info, 0, 0, |_| Ok(().into()))
				.unwrap()
				.unwrap();
		}

		assert_eq!(QueueTail::<T>::get(), 2);
	}

	#[benchmark]
	fn sweep(n: Linear<1, { T::MaxSweep::get() }>) {
		record_expired_tags::<T>(n);

		#[extrinsic_call]
		_(RawOrigin::Authorized, 0, n);

		assert_eq!(QueueHead::<T>::get(), u64::from(n));
	}

	#[benchmark]
	fn authorize_sweep() {
		record_expired_tags::<T>(1);
		let call = Call::<T>::sweep { first: 0, count: 1 };

		#[block]
		{
			call.authorize(TransactionSource::Local)
				.expect("`sweep` declares an authorize callback; qed")
				.unwrap();
		}
	}

	impl_benchmark_test_suite!(Pallet, crate::mock::new_test_ext(), crate::mock::Test);
}
