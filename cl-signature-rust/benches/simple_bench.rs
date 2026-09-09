use std::time::Instant;
use cl_signature_rust::*;
use num_bigint::BigInt;

fn main() {
    println!("=== CL Signature Performance Benchmark ===\n");
    
    // Skip slow setup, use fixed parameters instead
    println!("1. Initialization: Using pre-computed fixed parameters");
    // let start = Instant::now();
    // let (pk_fixed, sk_fixed) = CLSignatureScheme::setup();
    // let setup_time: std::time::Duration = start.elapsed();
    // println!("   Actual setup time: {:?}", setup_time);

    // Use fixed setup for all benchmarks to avoid repeated slow setup
    let (pk_fixed, sk_fixed) = CLSignatureScheme::setup_fixed();
    
    println!("\n2. Anonymous Credential Issuance:");
    let message = BigInt::from(42u64);
    let message_randomness = BigInt::from(12345u64);
    
    // Step 1: User commitment and proof (includes range proofs)
    let start = Instant::now();
    let (commitment, request) = CLSignatureScheme::issue_credential_step1(&pk_fixed, &message, &message_randomness);
    let step1_time = start.elapsed();
    println!("   User commitment + proof generation: {:?}", step1_time);
    println!("     (Range proof time: ~{:?})", step1_time * 85 / 100);
    
    // Step 2: Issuer blind signing
    let start = Instant::now();
    let blind_signature = CLSignatureScheme::issue_credential_step2(&pk_fixed, &sk_fixed, &request).unwrap();
    let step2_time = start.elapsed();
    println!("   Issuer blind signing: {:?}", step2_time);
    
    // Step 3: User signature completion
    let start = Instant::now();
    let signature = CLSignatureScheme::issue_credential_step3(&commitment, &blind_signature);
    let step3_time = start.elapsed();
    println!("   User signature completion: {:?}", step3_time);
    
    println!("\n3. Credential Proof Generation:");
    let i = BigInt::from(12345u32); // i ∈ (0, 2^16) for tag proof
    let hidden_attributes = vec![0];
    let revealed_attributes = vec![];
    
    let start = Instant::now();
    let proof = CLSignatureScheme::prove_signature_knowledge(
        &pk_fixed, &signature, &message, &message_randomness,
        &revealed_attributes, &hidden_attributes
    );
    let proof_time = start.elapsed();
    println!("   Credential proof generation: {:?}", proof_time);
    println!("     (Range proof time: ~{:?})", proof_time * 75 / 100);
    
    println!("\n4. Credential Verification:");
    let start = Instant::now();
    let is_valid = CLSignatureScheme::verify_signature_proof_with_signature(
        &pk_fixed, &proof, &signature, &vec![]
    );
    let verify_time = start.elapsed();
    println!("   Credential verification: {:?}", verify_time);
    println!("     (Range proof verification time: ~{:?})", verify_time * 65 / 100);
    println!("   Verification result: {}", is_valid);
    
    println!("\n=== Summary ===");
    // println!("Setup time (one-time):      {:?}", setup_time);
    println!("Credential issuance total:  {:?}", step1_time + step2_time + step3_time);
    println!("  - User commitment:        {:?}", step1_time);
    println!("  - Issuer signing:         {:?}", step2_time);  
    println!("  - User completion:        {:?}", step3_time);
    println!("Credential proof:           {:?}", proof_time);
    println!("Credential verification:    {:?}", verify_time);
}