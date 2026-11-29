#![no_main]

use bridge_core::{
    compute_commitment, compute_statement_id, derive_ecdh_pubkey, derive_mint_note,
    derive_nullifier, derive_viewing_key, ClaimPublicJournal, ClaimWitness,
};
use risc0_zkvm::guest::env;

risc0_zkvm::guest::entry!(main);

const SENDING_CHAIN_ID: u64 = 2;
const TARGET_CHAIN_ID: u64 = 1;
const TARGET_TOKEN_ADDRESS: [u8; 32] = [2; 32];

fn main() {
    // 1. env::read() ClaimWitness (works identically for both ECDH and ML-KEM-512 demos!)
    let witness: ClaimWitness = env::read();

    assert_eq!(witness.chain_id, SENDING_CHAIN_ID);

    if witness.deposit_event.amount < witness.relayer_fee {
        assert!(false, "ClaimWitness deposit is too low");
    }

    // 2. Verify Deposit event -> receipts_root -> finalized_headers_root (RFP-021) (Skipping for POC)

    // 3. Compute statement_id
    let statement_id = compute_statement_id(&witness.deposit_event, witness.chain_id);

    let pk_receiver = derive_ecdh_pubkey(&witness.sk_receiver);

    let computed_commitment = compute_commitment(
        &witness.salt,
        TARGET_CHAIN_ID,
        &TARGET_TOKEN_ADDRESS,
        &witness.deposit_event.token_address,
        witness.deposit_event.amount,
        &pk_receiver,
    );
    assert!(witness.deposit_event.commitment == computed_commitment);

    // 4. Derive viewing_key and nullifier from sk_receiver
    let viewing_key = derive_viewing_key(&witness.sk_receiver, &witness.deposit_event.commitment);
    let nullifier = derive_nullifier(&viewing_key, &statement_id);

    let receiver_mint_note = derive_mint_note(
        &TARGET_TOKEN_ADDRESS,
        witness.deposit_event.amount - witness.relayer_fee,
        &pk_receiver,
        &nullifier,
    );

    // 5. env::commit() ClaimPublicJournal
    let public_journal = ClaimPublicJournal {
        nullifier,
        total_amount: witness.deposit_event.amount,
        relayer_fee: witness.relayer_fee,
        receiver_mint_note,
    };

    env::commit(&public_journal);
}
