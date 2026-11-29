use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const LEZ_CHAIN_ID: u64 = 1;
pub const ETH_CHAIN_ID: u64 = 2;

pub const LEZ_WRAPPED_TOKEN_ADDRESS: [u8; 32] = [2; 32];
pub const ETH_ERC20_TOKEN_ADDRESS: [u8; 32] = [3; 32];

pub fn derive_ecdh_pubkey(sk_bytes: &[u8; 32]) -> [u8; 33] {
    let sk = SecretKey::from_slice(sk_bytes).expect("valid 32-byte scalar");
    let pk: PublicKey = sk.public_key(); // <-- Under the hood, this computes `sk * G`!
    pk.to_encoded_point(true) // `true` = 33-byte compressed point
        .as_bytes()
        .try_into()
        .unwrap()
}

pub fn compute_statement_id(deposit_event: &DepositEvent, chain_id: u64) -> [u8; 32] {
    let mut sha_instance = Sha256::new();
    sha_instance.update("statement_id".as_bytes());
    sha_instance.update(deposit_event.hash());
    sha_instance.update(chain_id.to_le_bytes());
    sha_instance.finalize().into()
}

pub fn compute_commitment(
    salt: &[u8; 32],
    target_chain_id: u64,
    target_token_address: &[u8; 32],
    token_address: &[u8; 32],
    amount: u128,
    pk_receiver: &[u8; 33],
) -> [u8; 32] {
    let mut sha_instance = Sha256::new();
    sha_instance.update("commitment".as_bytes());
    sha_instance.update(salt);
    sha_instance.update(&token_address);
    sha_instance.update(&target_chain_id.to_le_bytes());
    sha_instance.update(&target_token_address);
    sha_instance.update(&amount.to_le_bytes());
    sha_instance.update(&pk_receiver);

    sha_instance.finalize().into()
}

pub fn derive_viewing_key(sk_receiver: &[u8; 32], commitment: &[u8; 32]) -> [u8; 32] {
    let mut sha_instance = Sha256::new();
    sha_instance.update("viewing_key".as_bytes());
    sha_instance.update(&sk_receiver);
    sha_instance.update(commitment);
    sha_instance.finalize().into()
}

pub fn derive_nullifier(viewing_key: &[u8; 32], statement_id: &[u8; 32]) -> [u8; 32] {
    let mut sha_instance = Sha256::new();
    sha_instance.update("nullifier".as_bytes());
    sha_instance.update(&viewing_key);
    sha_instance.update(&statement_id);
    sha_instance.finalize().into()
}

pub fn derive_mint_note(
    target_token: &[u8; 32],
    net_amount: u128,
    receiver_pub_key: &[u8; 33],
    nullifier: &[u8; 32],
) -> [u8; 32] {
    let mut sha_instance = Sha256::new();
    sha_instance.update("lez_mint_note".as_bytes());
    sha_instance.update(&target_token);
    sha_instance.update(&net_amount.to_le_bytes());
    sha_instance.update(&receiver_pub_key);
    sha_instance.update(nullifier);

    sha_instance.finalize().into()
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DepositEvent {
    pub commitment: [u8; 32],
    pub ephermal_pubkey: Vec<u8>, // Holds 33-byte ECDH R, or 768-byte ML-KEM ciphertext
    pub token_address: [u8; 32],
    pub amount: u128,
}

impl DepositEvent {
    pub fn hash(&self) -> [u8; 32] {
        let mut sha_instance = Sha256::new();
        sha_instance.update(self.commitment);
        sha_instance.update(&self.ephermal_pubkey);
        sha_instance.update(self.token_address);
        sha_instance.update(self.amount.to_le_bytes());
        sha_instance.finalize().into()
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ClaimWitness {
    pub sk_receiver: [u8; 32],
    pub salt: [u8; 32],
    pub deposit_event: DepositEvent,
    pub hashed_merkle_paths: [u8; 32],
    pub chain_id: u64,
    pub target_chain_id: u64,
    pub target_token_address: [u8; 32],
    pub relayer_fee: u128,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ClaimPublicJournal {
    pub sending_chain_id: u64,
    pub target_chain_id: u64,
    pub target_token_address: [u8; 32],
    pub nullifier: [u8; 32],
    pub total_amount: u128,
    pub relayer_fee: u128,
    pub receiver_mint_note: [u8; 32],
}
