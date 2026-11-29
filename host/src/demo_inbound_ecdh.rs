use bridge_core::{
    compute_commitment, compute_statement_id, derive_nullifier, derive_viewing_key,
    ClaimPublicJournal, ClaimWitness, DepositEvent, ETH_CHAIN_ID, ETH_ERC20_TOKEN_ADDRESS,
    LEZ_CHAIN_ID, LEZ_WRAPPED_TOKEN_ADDRESS,
};
use k256::ecdh::diffie_hellman;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{PublicKey, SecretKey};
use methods::{CLAIM_AND_MINT_ELF, CLAIM_AND_MINT_ID};
use risc0_zkvm::{default_prover, ExecutorEnv, Prover};
use sha2::digest::Update;
use sha2::{Digest, Sha256};

pub fn run() {
    // 1. Bob has keypair: sk_receiver -> pk_receiver = derive_ecdh_pubkey(&sk_receiver)
    let bob_secret_key = SecretKey::random(&mut rand_core::OsRng);
    let bob_public_key = bob_secret_key.public_key();
    let bob_public_key_bytes: [u8; 33] = bob_public_key
        .to_encoded_point(true)
        .as_bytes()
        .try_into()
        .unwrap();

    // 2. Alice: generates ephemeral (r, R = r * G), computes ECDH shared secret S = r * pk_receiver,
    //    hashes salt = SHA256("commit_salt" || S), computes commitment C, and emits DepositEvent
    //    with `ephermal_pubkey: R.to_vec()` (33 bytes).
    let r = SecretKey::random(&mut rand_core::OsRng);
    let r_pubkey_bytes = r.public_key().to_encoded_point(true).as_bytes().to_vec(); // R = r * G (33 bytes)

    let s_alice = diffie_hellman(r.to_nonzero_scalar(), bob_public_key.as_affine());
    let salt: [u8; 32] = Sha256::new()
        .chain(b"commit_salt")
        .chain(s_alice.raw_secret_bytes())
        .finalize()
        .into();

    let source_token_address: [u8; 32] = ETH_ERC20_TOKEN_ADDRESS;
    let source_amount = 10_000;
    let commitment = compute_commitment(
        &salt,
        LEZ_CHAIN_ID,
        &LEZ_WRAPPED_TOKEN_ADDRESS,
        &source_token_address,
        source_amount,
        &bob_public_key_bytes,
    );

    let deposit_event = DepositEvent {
        commitment,
        ephermal_pubkey: r_pubkey_bytes,
        token_address: source_token_address,
        amount: source_amount,
    };

    // 3. Bob's wallet: scans DepositEvent, computes S = sk_receiver * R -> recovers salt -> matches C.
    let r_pubkey = PublicKey::from_sec1_bytes((&deposit_event.ephermal_pubkey).as_ref()).unwrap();
    let s_bob = diffie_hellman(bob_secret_key.to_nonzero_scalar(), r_pubkey.as_affine());
    let recovered_salt: [u8; 32] = Sha256::new()
        .chain(b"commit_salt")
        .chain(s_bob.raw_secret_bytes())
        .finalize()
        .into();
    let recovered_commitment: [u8; 32] = compute_commitment(
        &recovered_salt,
        LEZ_CHAIN_ID,
        &LEZ_WRAPPED_TOKEN_ADDRESS,
        &source_token_address,
        source_amount,
        &bob_public_key_bytes,
    );
    assert_eq!(
        commitment, recovered_commitment,
        "commitment must be recovered"
    );

    // 4. Bob's wallet: builds `ClaimWitness` and proves CLAIM_AND_MINT_ELF in RISC0 zkVM.
    let claim_witness = ClaimWitness {
        sk_receiver: bob_secret_key.to_bytes().try_into().unwrap(),
        salt: recovered_salt,
        deposit_event,
        hashed_merkle_paths: [1; 32],
        chain_id: ETH_CHAIN_ID,
        target_chain_id: LEZ_CHAIN_ID,
        target_token_address: LEZ_WRAPPED_TOKEN_ADDRESS,
        relayer_fee: 2,
    };

    let env = ExecutorEnv::builder()
        .write(&claim_witness)
        .expect("failed to serialize witness")
        .build()
        .expect("failed to build ExecutorEnv");

    let prover = default_prover();
    let prove_info = prover
        .prove(env, CLAIM_AND_MINT_ELF)
        .expect("zk proving failed");

    let receipt = prove_info.receipt;

    // 5. Relayer submits `receipt` -> LEZ Bridge Verifier verifies the proof & reads the Journal:
    receipt
        .verify(CLAIM_AND_MINT_ID)
        .expect("zk proof verification failed!");

    let journal: ClaimPublicJournal = receipt
        .journal
        .decode()
        .expect("failed to decode ClaimPublicJournal");

    assert_eq!(journal.sending_chain_id, ETH_CHAIN_ID);
    assert_eq!(journal.target_chain_id, LEZ_CHAIN_ID);
    assert_eq!(journal.target_token_address, LEZ_WRAPPED_TOKEN_ADDRESS);

    println!("✅ ZK Proof verified on LEZ!");
    println!("Nullifier:0x{}", hex::encode(journal.nullifier));
    println!("Total Amount:{}", journal.total_amount);
    println!("Relayer Fee:{}", journal.relayer_fee);
    println!(
        "Bob Shielded Note:0x{}",
        hex::encode(journal.receiver_mint_note)
    );

    // 6. Bob shares ONLY `viewing_key` for this deposit with an Auditor:
    let bob_sk_bytes: [u8; 32] = bob_secret_key.to_bytes().try_into().unwrap();
    let viewing_key = derive_viewing_key(&bob_sk_bytes, &commitment);

    // Auditor independently computes statement_id and nullifier (without sk_bob!):
    let auditor_stmt_id = compute_statement_id(&claim_witness.deposit_event, ETH_CHAIN_ID);
    let auditor_nullifier = derive_nullifier(&viewing_key, &auditor_stmt_id);

    assert_eq!(
        auditor_nullifier, journal.nullifier,
        "Auditor nullifier must match on-chain journal!"
    );
    println!("✅ Auditor verified the claim on LEZ using only the viewing key!");
}
