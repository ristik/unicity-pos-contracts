//! Copy into crates/unicity/execution/tests of the pinned ureth checkout and run
//! cargo test -p reth-unicity-execution --test native_custody_hook -- --nocapture.
//! VR_NATIVE_HOOK_STATE names the Forge snapshot directory and VR_NATIVE_HOOK_PROFILE
//! names bft-core's deploy/testnet/measurements/vr-hook-pos16.json.

use alloy_genesis::GenesisAccount;
use alloy_primitives::{address, b256, keccak256, Address, B256, U256};
use reth_unicity_execution::{
    hook::{run_hooks, HookEnv, HookOutcome, RecordsHook},
    SEAL_REGISTRY,
};
use revm::{
    bytecode::Bytecode,
    database::{CacheDB, EmptyDB},
    state::AccountInfo,
    DatabaseRef,
};
use std::{collections::BTreeMap, fs, path::Path};

const VR: Address = address!("ff00000000000000000000000000000000000003");
const VR_SLOT: B256 = b256!("2015195c564edf8b5942ad7bb1fe48e96d190815eb762db2ddff1d85ce73f900");
type DB = CacheDB<EmptyDB>;

fn load(dir: &Path, name: &str) -> DB {
    let accounts: BTreeMap<Address, GenesisAccount> =
        serde_json::from_slice(&fs::read(dir.join(format!("{name}.json"))).unwrap()).unwrap();
    let mut db = DB::new(EmptyDB::default());
    for (address, account) in accounts {
        let code = Bytecode::new_raw(account.code.unwrap_or_default());
        db.insert_account_info(
            address,
            AccountInfo {
                balance: account.balance,
                nonce: account.nonce.unwrap_or_default(),
                code_hash: code.hash_slow(),
                code: Some(code),
                ..Default::default()
            },
        );
        for (key, value) in account.storage.unwrap_or_default() {
            db.insert_account_storage(
                address,
                U256::from_be_bytes(key.0),
                U256::from_be_bytes(value.0),
            )
            .unwrap();
        }
    }
    db
}

fn read(db: &DB, address: Address, slot: U256) -> U256 {
    db.storage_ref(address, slot).unwrap()
}

fn vr(db: &DB, offset: u64) -> U256 {
    read(db, VR, U256::from_be_bytes(VR_SLOT.0) + U256::from(offset))
}

fn vr_cursor(db: &DB) -> u64 {
    let status: [u8; 32] = vr(db, 6).to_be_bytes();
    u64::from_be_bytes(status[15..23].try_into().unwrap())
}

fn key(result: U256, domain: &[u8], domain_first: bool) -> U256 {
    let mut words = [0; 64];
    let (a, b) = words.split_at_mut(32);
    let (result_word, domain_word) = if domain_first { (b, a) } else { (a, b) };
    result_word.copy_from_slice(&result.to_be_bytes::<32>());
    domain_word.copy_from_slice(keccak256(domain).as_slice());
    U256::from_be_bytes(keccak256(words).0)
}

#[test]
fn standing_native_custody_runs_at_the_pinned_hook_budget() {
    let dir = std::env::var("VR_NATIVE_HOOK_STATE").unwrap();
    let dir = Path::new(&dir);
    let chain_id = serde_json::from_slice(&fs::read(dir.join("chain-id.json")).unwrap()).unwrap();
    let profile: serde_json::Value = serde_json::from_slice(
        &fs::read(std::env::var("VR_NATIVE_HOOK_PROFILE").unwrap()).unwrap(),
    )
    .unwrap();
    let field = |key: &str| profile[key].as_u64().unwrap();
    let h = field("h");
    let combined = profile["combined"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| case["reservation"].as_u64().unwrap())
        .max()
        .unwrap();
    let records = (5 * (field("records") + field("boundary")).max(combined)).div_ceil(4);
    let hook = RecordsHook {
        custody: VR,
        election: VR,
        h_records: h.try_into().unwrap(),
        record_gas: records.div_ceil(h),
        elect_gas: (5 * field("elect")).div_ceil(4),
    };
    let budget = hook.envelope_gas().unwrap();
    let env = HookEnv::at(chain_id, 200, 1_700_000_000);
    let run = |db: &mut DB, name| {
        let out: HookOutcome = run_hooks(db, &hook, &env, keccak256("pos/origin"), budget).unwrap();
        println!(
            "{name}: {out:?}, envelope={budget}, election={}",
            hook.elect_gas
        );
        assert!(out.gas_spent <= budget);
        out
    };
    let holder = |db: &DB| Address::from_word(B256::from(vr(db, 55).to_be_bytes::<32>()));
    let count = |db: &DB| read(db, SEAL_REGISTRY, U256::ZERO);
    let cursor = |db: &DB| read(db, holder(db), U256::from(15));
    let reserve = |db: &DB| {
        let result = vr(db, 1);
        assert_ne!(result, U256::ZERO);
        let reservation = key(result, b"unicity.p85.native-reservation.v1", false);
        assert_ne!(read(db, holder(db), reservation), U256::ZERO);
        result
    };

    let mut catchup = load(dir, "catchup");
    assert_eq!(U256::from(vr_cursor(&catchup)), count(&catchup));
    assert_eq!(cursor(&catchup) + U256::from(1), count(&catchup));
    let out = run(
        &mut catchup,
        "ordinary close, holder only, then native election",
    );
    assert_eq!((out.applied, out.elected), (1, Some(2)));
    assert_eq!(cursor(&catchup), count(&catchup));
    let result = reserve(&catchup);

    let mut ack = load(dir, "ack");
    assert_eq!(vr(&ack, 1), result);
    assert_eq!(count(&ack) - cursor(&ack), U256::from(h));
    let out = run(
        &mut ack,
        "full H with native Ack, Boundary and incumbent Closure",
    );
    assert_eq!(out.applied, h);
    assert_eq!(cursor(&ack), count(&ack));
    assert_eq!(vr(&ack, 1), U256::ZERO);
    assert_eq!(vr(&ack, 2), result);
    let assignment = key(result, b"unicity.p85.primary-assignment", true);
    assert_eq!(read(&ack, holder(&ack), U256::from(14)), assignment);

    let mut full = load(dir, "full-roster");
    let out = run(&mut full, "16-seat native election");
    assert_eq!((out.applied, out.elected), (0, Some(2)));
    reserve(&full);
}
