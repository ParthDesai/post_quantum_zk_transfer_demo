use bridge_core::{
    compute_commitment, compute_statement_id, derive_mint_note, derive_nullifier,
    derive_viewing_key, ClaimPublicJournal, ClaimWitness, DepositEvent, ETH_CHAIN_ID,
    ETH_ERC20_TOKEN_ADDRESS, LEZ_CHAIN_ID, LEZ_WRAPPED_TOKEN_ADDRESS,
};
use k256::ecdh::diffie_hellman;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::{PublicKey, SecretKey};
use methods::{CLAIM_AND_MINT_ELF, CLAIM_AND_MINT_ID};
use risc0_zkvm::{default_prover, ExecutorEnv, Prover};
use sha2::digest::Update;
use sha2::{Digest, Sha256};

pub fn run() {
    // 1. Bob's Ethereum keypair: sk_receiver -> pk_receiver = sk_receiver * G (secp256k1)
    let bob_eth_secret_key = SecretKey::random(&mut rand_core::OsRng);
    let bob_eth_public_key = bob_eth_secret_key.public_key();
    let bob_eth_pubkey_bytes: [u8; 33] = bob_eth_public_key
        .to_encoded_point(true)
        .as_bytes()
        .try_into()
        .unwrap();

    // 2. Burn on LEZ: Burner generates ephemeral keypair(r, R = r * G), computes salt with Bob's Ethereum pubkey,
    //    computes withdrawal commitment C (targeting ETH_CHAIN_ID and ETH_ERC20_TOKEN_ADDRESS),
    //    burns wrapped tokens on LEZ, and appends BurnEvent to LEZ Bridge Account's cumulative withdrawal tree.
    let r = SecretKey::random(&mut rand_core::OsRng);
    let r_pubkey_bytes = r.public_key().to_encoded_point(true).as_bytes().to_vec();

    let s_burner = diffie_hellman(r.to_nonzero_scalar(), bob_eth_public_key.as_affine());
    let salt: [u8; 32] = Sha256::new()
        .chain(b"commit_salt")
        .chain(s_burner.raw_secret_bytes())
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
        ephermal_pubkey: r_pubkey_bytes,
        token_address: LEZ_WRAPPED_TOKEN_ADDRESS,
        amount: burn_amount,
    };

    // 3. Bedrock Checkpoint + LEZ Execution Proof anchors the withdrawal_root on Ethereum Vault.
    //    Bob's wallet scans LEZ BurnEvents using his Ethereum secret key, recovers salt, and matches C.
    let r_pubkey = PublicKey::from_sec1_bytes((&lez_burn_event.ephermal_pubkey).as_ref()).unwrap();
    let s_bob = diffie_hellman(bob_eth_secret_key.to_nonzero_scalar(), r_pubkey.as_affine());
    let recovered_salt: [u8; 32] = Sha256::new()
        .chain(b"commit_salt")
        .chain(s_bob.raw_secret_bytes())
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
        "Outbound withdrawal commitment must match"
    );

    // 4. Bob's wallet runs the EXACT SAME `CLAIM_AND_MINT_ELF` RISC0 guest program to generate the withdrawal proof!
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

    // 5. Ethereum Vault Contract verifies the RISC0 proof (`CLAIM_AND_MINT_ID`), checks recipient binding
    //    against `journal.receiver_mint_note`, records `journal.nullifier`, and releases escrowed ERC-20!
    receipt
        .verify(CLAIM_AND_MINT_ID)
        .expect("Ethereum Vault: zk proof verification failed!");

    let journal: ClaimPublicJournal = receipt
        .journal
        .decode()
        .expect("failed to decode ClaimPublicJournal");

    assert_eq!(journal.sending_chain_id, LEZ_CHAIN_ID);
    assert_eq!(journal.target_chain_id, ETH_CHAIN_ID);
    assert_eq!(journal.target_token_address, ETH_ERC20_TOKEN_ADDRESS);

    // Ethereum Vault verifies that `bob_eth_pubkey_bytes` matches `journal.receiver_mint_note` before transferring ERC-20:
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

    println!("✅ Outbound (LEZ -> ETH) ZK Proof verified by Ethereum Vault!");
    println!("Nullifier: 0x{}", hex::encode(journal.nullifier));
    println!("Funds Released to Bob: {} ERC-20 tokens", net_payout);
    println!("Relayer Fee Paid: {} ERC-20 tokens", journal.relayer_fee);

    // 6. Auditor verification using only Bob's outbound `viewing_key`:
    let bob_sk_bytes: [u8; 32] = bob_eth_secret_key.to_bytes().try_into().unwrap();
    let viewing_key = derive_viewing_key(&bob_sk_bytes, &withdrawal_commitment);
    let auditor_stmt_id = compute_statement_id(&claim_witness.deposit_event, LEZ_CHAIN_ID);
    let auditor_nullifier = derive_nullifier(&viewing_key, &auditor_stmt_id);
    assert_eq!(
        auditor_nullifier, journal.nullifier,
        "Auditor outbound nullifier must match Ethereum Vault journal!"
    );
    println!("✅ Auditor verified the outbound release on Ethereum using only the viewing key!");
}
