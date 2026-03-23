//! Opaque handle tables for FFI state management

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

use crate::clsag::nonce::NonceSecrets;
use crate::keygen::{Round1State, Round2State};

/// Generic handle table mapping u64 handles to owned values
pub struct HandleTable<T> {
    items: HashMap<u64, T>,
    next_id: u64,
}

impl<T> HandleTable<T> {
    pub fn new() -> Self {
        Self {
            items: HashMap::new(),
            next_id: 1,
        }
    }

    pub fn insert(&mut self, item: T) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.items.insert(id, item);
        id
    }

    pub fn remove(&mut self, id: u64) -> Option<T> {
        self.items.remove(&id)
    }
}

// DKG round 1 state handles
static DKG_R1_HANDLES: LazyLock<Mutex<HandleTable<Round1State>>> =
    LazyLock::new(|| Mutex::new(HandleTable::new()));

// DKG round 2 state handles
static DKG_R2_HANDLES: LazyLock<Mutex<HandleTable<Round2State>>> =
    LazyLock::new(|| Mutex::new(HandleTable::new()));

// Nonce secret handles
static NONCE_HANDLES: LazyLock<Mutex<HandleTable<NonceSecrets>>> =
    LazyLock::new(|| Mutex::new(HandleTable::new()));

pub fn store_dkg_r1(s: Round1State) -> u64 {
    DKG_R1_HANDLES.lock().unwrap().insert(s)
}
pub fn take_dkg_r1(h: u64) -> Option<Round1State> {
    DKG_R1_HANDLES.lock().unwrap().remove(h)
}

pub fn store_dkg_r2(s: Round2State) -> u64 {
    DKG_R2_HANDLES.lock().unwrap().insert(s)
}
pub fn take_dkg_r2(h: u64) -> Option<Round2State> {
    DKG_R2_HANDLES.lock().unwrap().remove(h)
}

pub fn store_nonce(s: NonceSecrets) -> u64 {
    NONCE_HANDLES.lock().unwrap().insert(s)
}
pub fn take_nonce(h: u64) -> Option<NonceSecrets> {
    NONCE_HANDLES.lock().unwrap().remove(h)
}
