#![no_main]

use bridge_core::{
    compute_commitment, compute_statement_id, derive_ecdh_pubkey, derive_mint_note,
    derive_nullifier, derive_viewing_key, ClaimPublicJournal, ClaimWitness,
};
use risc0_zkvm::guest::env;

risc0_zkvm::guest::entry!(main);

fn main() {
    // 1. env::read() ClaimWitness
    //    This single guest program works for both directions:
    //    - Inbound  (Ethereum [Chain 2] -> LEZ [Chain 1]: Lock & Mint)
    //    - Outbound (LEZ [Chain 1] -> Ethereum [Chain 2]: Burn & Release)
    let witness: ClaimWitness = env::read();

    assert_ne!(
        witness.chain_id, witness.target_chain_id,
        "Source and target chains must differ"
    );

    if witness.deposit_event.amount < witness.relayer_fee {
        assert!(false, "ClaimWitness deposit is too low");
    }

    // 2. Verify event inclusion under finalized_headers_root (Inbound) or cumulative withdrawal_root (Outbound)

    // 3. Compute deterministic statement_id
    let statement_id = compute_statement_id(&witness.deposit_event, witness.chain_id);

    let pk_receiver = derive_ecdh_pubkey(&witness.sk_receiver);

    let computed_commitment = compute_commitment(
        &witness.salt,
        witness.target_chain_id,
        &witness.target_token_address,
        &witness.deposit_event.token_address,
        witness.deposit_event.amount,
        &pk_receiver,
    );
    assert!(witness.deposit_event.commitment == computed_commitment);

    // 4. Derive viewing_key and nullifier from sk_receiver
    let viewing_key = derive_viewing_key(&witness.sk_receiver, &witness.deposit_event.commitment);
    let nullifier = derive_nullifier(&viewing_key, &statement_id);

    let receiver_mint_note = derive_mint_note(
        &witness.target_token_address,
        witness.deposit_event.amount - witness.relayer_fee,
        &pk_receiver,
        &nullifier,
    );

    // 5. env::commit() ClaimPublicJournal
    let public_journal = ClaimPublicJournal {
        sending_chain_id: witness.chain_id,
        target_chain_id: witness.target_chain_id,
        target_token_address: witness.target_token_address,
        nullifier,
        total_amount: witness.deposit_event.amount,
        relayer_fee: witness.relayer_fee,
        receiver_mint_note,
    };

    env::commit(&public_journal);
}
