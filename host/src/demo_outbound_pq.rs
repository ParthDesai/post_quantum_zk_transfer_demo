use bridge_core::{
    compute_commitment, compute_statement_id, derive_mint_note, derive_nullifier,
    derive_viewing_key, ClaimPublicJournal, ClaimWitness, DepositEvent, ETH_CHAIN_ID,
    ETH_ERC20_TOKEN_ADDRESS, LEZ_CHAIN_ID, LEZ_WRAPPED_TOKEN_ADDRESS,
};
use fips203::ml_kem_512::CipherText;
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::SecretKey;
use methods::{CLAIM_AND_MINT_ELF, CLAIM_AND_MINT_ID};
use risc0_zkvm::{default_prover, ExecutorEnv, Prover};
use sha2::digest::Update;
use sha2::{Digest, Sha256};

pub fn run() {
    // 1. Bob's Ethereum keypair + ML-KEM-512 keypair derived deterministically from Bob's secret key
    let bob_eth_secret_key = SecretKey::random(&mut rand_core::OsRng);
    let bob_eth_public_key = bob_eth_secret_key.public_key();
    let bob_eth_pubkey_bytes: [u8; 33] = bob_eth_public_key
        .to_encoded_point(true)
        .as_bytes()
        .try_into()
        .unwrap();

    let d: [u8; 32] = Sha256::new()
        .chain(b"ml_kem_512_d")
        .chain(&bob_eth_secret_key.to_bytes())
        .finalize()
        .into();
    let z: [u8; 32] = Sha256::new()
        .chain(b"ml_kem_512_z")
        .chain(&bob_eth_secret_key.to_bytes())
        .finalize()
        .into();
    let (ek_bob, dk_bob) = fips203::ml_kem_512::KG::keygen_from_seed(d, z);

    // 2. Burn on LEZ with ML-KEM-512 encapsulated salt
    let (s, ct) = ek_bob
        .try_encaps_with_rng(&mut rand_core::OsRng)
        .expect("encapsulation should work");
    let salt: [u8; 32] = Sha256::new()
        .chain(b"commit_salt")
        .chain(&s.into_bytes())
        .finalize()
        .into();

    let burn_amount = 10_000;
    let withdrawal_commitment = compute_commitment(
        &salt,
        ETH_CHAIN_ID,
        &ETH_ERC20_TOKEN_ADDRESS,
        &LEZ_WRAPPED_TOKEN_ADDRESS,
        burn_amount,
        &bob_eth_pubkey_bytes,
    );

    let lez_burn_event = DepositEvent {
        commitment: withdrawal_commitment,
        ephermal_pubkey: ct.into_bytes().to_vec(),
        token_address: LEZ_WRAPPED_TOKEN_ADDRESS,
        amount: burn_amount,
    };

    // 3. Bob's wallet scans LEZ BurnEvent and decapsulates `ct` using `dk_bob`
    let reconstructed_ct =
        CipherText::try_from_bytes(lez_burn_event.clone().ephermal_pubkey.try_into().unwrap())
            .unwrap();
    let recovered_s = dk_bob.try_decaps(&reconstructed_ct).unwrap();
    let recovered_salt: [u8; 32] = Sha256::new()
        .chain(b"commit_salt")
        .chain(&recovered_s.into_bytes())
        .finalize()
        .into();
    let recovered_commitment = compute_commitment(
        &recovered_salt,
        ETH_CHAIN_ID,
        &ETH_ERC20_TOKEN_ADDRESS,
        &LEZ_WRAPPED_TOKEN_ADDRESS,
        burn_amount,
        &bob_eth_pubkey_bytes,
    );
    assert_eq!(
        withdrawal_commitment, recovered_commitment,
        "Outbound PQ withdrawal commitment must match"
    );

    // 4. Bob's wallet proves the EXACT SAME `CLAIM_AND_MINT_ELF` in RISC0 zkVM
    let relayer_fee = 5;
    let claim_witness = ClaimWitness {
        sk_receiver: bob_eth_secret_key.to_bytes().try_into().unwrap(),
        salt: recovered_salt,
        deposit_event: lez_burn_event,
        hashed_merkle_paths: [1; 32],
        chain_id: LEZ_CHAIN_ID,
        target_chain_id: ETH_CHAIN_ID,
        target_token_address: ETH_ERC20_TOKEN_ADDRESS,
        relayer_fee,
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

    // 5. Ethereum Vault verifies proof, checks recipient payout binding, and releases escrowed ERC-20
    receipt
        .verify(CLAIM_AND_MINT_ID)
        .expect("Ethereum Vault: post quantum ZK proof verification failed!");

    let journal: ClaimPublicJournal = receipt
        .journal
        .decode()
        .expect("failed to decode ClaimPublicJournal");

    let net_payout = journal.total_amount - journal.relayer_fee;
    let expected_payout_note = derive_mint_note(
        &ETH_ERC20_TOKEN_ADDRESS,
        net_payout,
        &bob_eth_pubkey_bytes,
        &journal.nullifier,
    );
    assert_eq!(
        expected_payout_note, journal.receiver_mint_note,
        "Ethereum Vault: Recipient payout binding mismatch!"
    );

    println!("✅ Outbound Post-Quantum (LEZ -> ETH) ZK Proof verified by Ethereum Vault!");
    println!("Nullifier:0x{}", hex::encode(journal.nullifier));
    println!("Escrow Released to Bob:{} ERC-20 tokens", net_payout);
    println!("Relayer Fee Paid:{} ERC-20 tokens", journal.relayer_fee);

    // 6. Auditor verification using only Bob's outbound `viewing_key`
    let bob_sk_bytes: [u8; 32] = bob_eth_secret_key.to_bytes().try_into().unwrap();
    let viewing_key = derive_viewing_key(&bob_sk_bytes, &withdrawal_commitment);
    let auditor_stmt_id = compute_statement_id(&claim_witness.deposit_event, LEZ_CHAIN_ID);
    let auditor_nullifier = derive_nullifier(&viewing_key, &auditor_stmt_id);
    assert_eq!(
        auditor_nullifier, journal.nullifier,
        "Auditor outbound nullifier must match Ethereum Vault journal"
    );
    println!("✅ Auditor verified the PQ outbound release on Ethereum using only the viewing key!");
}
