use bridge_core::{
    compute_commitment, compute_statement_id, derive_nullifier, derive_viewing_key,
    ClaimPublicJournal, ClaimWitness, DepositEvent, ETH_CHAIN_ID, ETH_ERC20_TOKEN_ADDRESS,
    LEZ_CHAIN_ID, LEZ_WRAPPED_TOKEN_ADDRESS,
};
use fips203::ml_kem_512::CipherText;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::SecretKey;
use methods::{CLAIM_AND_MINT_ELF, CLAIM_AND_MINT_ID};
use risc0_zkvm::{default_prover, ExecutorEnv, Prover};
use sha2::digest::Update;
use sha2::Digest;

pub fn run() {
    // 1. Bob has:
    //    - Standard keypair: sk_receiver -> pk_receiver = derive_ecdh_pubkey(&sk_receiver)
    //    - ML-KEM-512 keypair: (ek_bob, dk_bob) derived from seed via `fips203::ml_kem_512::KG::keygen_from_seed(d, z)`
    let bob_secret_key = SecretKey::random(&mut rand_core::OsRng);
    let bob_public_key = bob_secret_key.public_key();
    let bob_public_key_bytes: [u8; 33] = bob_public_key
        .to_encoded_point(true) // `true` = 33-byte compressed point
        .as_bytes()
        .try_into()
        .unwrap();

    let d: [u8; 32] = sha2::Sha256::new()
        .chain(b"ml_kem_512_d")
        .chain(&bob_secret_key.to_bytes())
        .finalize()
        .into();
    let z: [u8; 32] = sha2::Sha256::new()
        .chain(b"ml_kem_512_z")
        .chain(&bob_secret_key.to_bytes())
        .finalize()
        .into();

    let (ek_bob, dk_bob) = fips203::ml_kem_512::KG::keygen_from_seed(d, z);

    // 2. Alice: encapsulates shared secret against ek_bob -> (S, ct),
    //    hashes salt = SHA256("commit_salt" || S), computes commitment C with pk_receiver,
    //    and emits DepositEvent with `ephermal_pubkey: ct.into_bytes().to_vec()` (768 bytes).
    let (s, ct) = ek_bob
        .try_encaps_with_rng(&mut rand_core::OsRng)
        .expect("encapsulation should work");
    let salt: [u8; 32] = sha2::Sha256::new()
        .chain(b"commit_salt")
        .chain(&s.into_bytes())
        .finalize()
        .into();

    let source_token_address: [u8; 32] = ETH_ERC20_TOKEN_ADDRESS;
    let source_amount = 10_000;
    let commitment: [u8; 32] = compute_commitment(
        &salt,
        LEZ_CHAIN_ID,
        &LEZ_WRAPPED_TOKEN_ADDRESS,
        &source_token_address,
        source_amount,
        &bob_public_key_bytes,
    );

    let deposit_event = DepositEvent {
        commitment,
        ephermal_pubkey: ct.into_bytes().to_vec(),
        token_address: source_token_address,
        amount: source_amount,
    };

    // 3. Bob's wallet: scans DepositEvent, decapsulates `ct` with `dk_bob` -> recovers S -> salt -> matches C.
    let reconstructed_ct =
        CipherText::try_from_bytes(deposit_event.clone().ephermal_pubkey.try_into().unwrap())
            .unwrap();
    let recovered_s = dk_bob.try_decaps(&reconstructed_ct).unwrap();
    let recovered_salt: [u8; 32] = sha2::Sha256::new()
        .chain(b"commit_salt")
        .chain(&recovered_s.into_bytes())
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
        recovered_commitment, commitment,
        "commitment must be recovered"
    );

    // 4. Bob's wallet: builds `ClaimWitness` and proves the EXACT SAME `CLAIM_AND_MINT_ELF` in RISC0 zkVM!
    let claim_witness = ClaimWitness {
        sk_receiver: bob_secret_key.to_bytes().try_into().unwrap(),
        salt: recovered_salt,
        deposit_event,
        hashed_merkle_paths: [1; 32],
        chain_id: ETH_CHAIN_ID,
        target_chain_id: LEZ_CHAIN_ID,
        target_token_address: LEZ_WRAPPED_TOKEN_ADDRESS,
        relayer_fee: 1,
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
        .expect("ZK proof verification failed!");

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
