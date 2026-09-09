use std::time::Instant;
use cl_signature_rust::*;
use num_bigint::{BigInt, RandBigInt};
use rand::{thread_rng, Rng};
use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use curve25519_dalek_ng::scalar::Scalar;
use merlin::Transcript;

fn main() {
    println!("=== Detailed Range Proof Performance Benchmark ===\n");
    
    println!("1. Initialization: Using pre-computed fixed parameters");
    let (pk_fixed, sk_fixed) = CLSignatureScheme::setup_fixed();
    
    println!("\n2. Anonymous Credential Issuance:");
    let message = BigInt::from(42u64);
    let message_randomness = BigInt::from(12345u64);
    
    // Detailed timing for Step 1: User commitment and proof
    println!("\n2.1. Detailed Credential Issuance Step 1 Timing:");
    
    // Time the message range proof creation separately
    let start = Instant::now();
    let message_range_proof = create_message_range_proof(&message).unwrap();
    let message_range_proof_time = start.elapsed();
    println!("   Message range proof creation: {:?}", message_range_proof_time);
    
    // Time the randomness range proof creation separately  
    let start = Instant::now();
    let randomness_range_proof = create_randomness_range_proof(&message_randomness).unwrap();
    let randomness_range_proof_time = start.elapsed();
    println!("   Randomness range proof creation: {:?}", randomness_range_proof_time);
    
    // Time the complete step1 (includes both range proofs + ZK proof)
    let start = Instant::now();
    let (commitment, request) = CLSignatureScheme::issue_credential_step1(&pk_fixed, &message, &message_randomness);
    let step1_time = start.elapsed();
    println!("   User commitment + proof generation (total): {:?}", step1_time);
    
    let total_range_proof_time = message_range_proof_time + randomness_range_proof_time;
    println!("   Total range proof time in issuance: {:?}", total_range_proof_time);
    println!("   Non-range-proof time in issuance: {:?}", step1_time.saturating_sub(total_range_proof_time));
    
    // Step 2: Time issuer blind signing with detailed range proof verification
    println!("\n2.2. Detailed Credential Issuance Step 2 Timing:");
    
    // Time range proof verification separately
    let start = Instant::now();
    let range_proofs_valid = verify_issuance_range_proofs(&request.message_range_proof, &request.randomness_range_proof);
    let range_verification_time = start.elapsed();
    println!("   Range proof verification: {:?}", range_verification_time);
    println!("   Range proofs valid: {}", range_proofs_valid);
    
    // Time the complete step2 
    let start = Instant::now();
    let blind_signature = CLSignatureScheme::issue_credential_step2(&pk_fixed, &sk_fixed, &request).unwrap();
    let step2_time = start.elapsed();
    println!("   Issuer blind signing (total): {:?}", step2_time);
    println!("   Non-range-verification time in signing: {:?}", step2_time.saturating_sub(range_verification_time));
    
    // Step 3: User signature completion
    let start = Instant::now();
    let signature = CLSignatureScheme::issue_credential_step3(&commitment, &blind_signature);
    let step3_time = start.elapsed();
    println!("   User signature completion: {:?}", step3_time);
    
    println!("\n3. Credential Proof Generation:");
    let i = BigInt::from(12345u32); // i ∈ (0, 2^16) for tag proof
    let hidden_attributes = vec![0];
    let revealed_attributes = vec![];
    
    // Detailed timing for proof generation range proofs
    println!("\n3.1. Detailed Credential Proof Range Proof Timing:");
    
    // Time epsilon range proof creation
    let mut rng = thread_rng();
    let e_bits = signature.e.bits() as usize;
    let epsilon_min = BigInt::from(1u64) << (e_bits - 1);
    let epsilon_max = BigInt::from(1u64) << e_bits;
    let epsilon_tilde = rng.gen_bigint_range(&epsilon_min, &epsilon_max);
    
    let start = Instant::now();
    let epsilon_range_proof = create_epsilon_range_proof(&epsilon_tilde, e_bits).unwrap();
    let epsilon_range_proof_time = start.elapsed();
    println!("   Epsilon range proof creation: {:?}", epsilon_range_proof_time);
    
    // Time xi range proof creation
    let lm_bits = 256; // LARGE_M
    let xi_min = BigInt::from(1u64) << (lm_bits - 1);
    let xi_max = BigInt::from(1u64) << lm_bits;
    let xi_tilde = rng.gen_bigint_range(&xi_min, &xi_max);
    
    let start = Instant::now();
    let xi_range_proof = create_xi_range_proof(&xi_tilde, lm_bits).unwrap();
    let xi_range_proof_time = start.elapsed();
    println!("   Xi range proof creation: {:?}", xi_range_proof_time);
    
    
    // Time the complete proof generation
    let start = Instant::now();
    let proof = CLSignatureScheme::prove_signature_knowledge(
        &pk_fixed, &signature, &message, &message_randomness,
        &revealed_attributes, &hidden_attributes
    );
    let proof_time = start.elapsed();
    println!("   Credential proof generation (total): {:?}", proof_time);
    
    let total_proof_range_proof_time = epsilon_range_proof_time + xi_range_proof_time;
    println!("   Total range proof time in proving: {:?}", total_proof_range_proof_time);
    println!("   Non-range-proof time in proving: {:?}", proof_time.saturating_sub(total_proof_range_proof_time));
    
    println!("\n4. Credential Verification:");
    
    // Detailed timing for verification range proofs
    println!("\n4.1. Detailed Credential Verification Range Proof Timing:");
    
    // Time epsilon range proof verification
    let start = Instant::now();
    let epsilon_range_valid = verify_epsilon_range_proof(&proof.epsilon_range_proof, e_bits);
    let epsilon_verification_time = start.elapsed();
    println!("   Epsilon range proof verification: {:?}", epsilon_verification_time);
    println!("   Epsilon range proof valid: {}", epsilon_range_valid);
    
    // Time xi range proof verification
    let start = Instant::now();
    let xi_range_valid = verify_xi_range_proof(&proof.xi_range_proof, lm_bits);
    let xi_verification_time = start.elapsed();
    println!("   Xi range proof verification: {:?}", xi_verification_time);
    println!("   Xi range proof valid: {}", xi_range_valid);
    
    
    // Time the complete verification
    let start = Instant::now();
    let is_valid = CLSignatureScheme::verify_signature_proof_with_signature(
        &pk_fixed, &proof, &signature, &vec![]
    );
    let verify_time = start.elapsed();
    println!("   Credential verification (total): {:?}", verify_time);
    println!("   Verification result: {}", is_valid);
    
    let total_verification_range_proof_time = epsilon_verification_time + xi_verification_time;
    println!("   Total range proof verification time: {:?}", total_verification_range_proof_time);
    println!("   Non-range-proof verification time: {:?}", verify_time.saturating_sub(total_verification_range_proof_time));
    
    println!("\n=== Detailed Range Proof Summary ===");
    println!("Credential Issuance Phase:");
    println!("  - Message range proof creation:     {:?}", message_range_proof_time);
    println!("  - Randomness range proof creation:  {:?}", randomness_range_proof_time);
    println!("  - Total issuance range proof time:  {:?}", total_range_proof_time);
    println!("  - Range proof verification time:    {:?}", range_verification_time);
    
    println!("Credential Proof Phase:");
    println!("  - Epsilon range proof creation:     {:?}", epsilon_range_proof_time);
    println!("  - Xi range proof creation:          {:?}", xi_range_proof_time);
    println!("  - Total proof range proof time:     {:?}", total_proof_range_proof_time);
    
    println!("Credential Verification Phase:");
    println!("  - Epsilon range proof verification: {:?}", epsilon_verification_time);
    println!("  - Xi range proof verification:      {:?}", xi_verification_time);
    println!("  - Total verification range proof:   {:?}", total_verification_range_proof_time);
    
    println!("\n=== Overall Summary ===");
    println!("Credential issuance total:  {:?}", step1_time + step2_time + step3_time);
    println!("  - User commitment:        {:?}", step1_time);
    println!("  - Issuer signing:         {:?}", step2_time);  
    println!("  - User completion:        {:?}", step3_time);
    println!("Credential proof:           {:?}", proof_time);
    println!("Credential verification:    {:?}", verify_time);
}

// Helper functions to create individual range proofs for timing
fn create_message_range_proof(message: &BigInt) -> Result<LargeRangeProof, &'static str> {
    let mut rng = thread_rng();
    create_large_range_proof_blocks(message, 256, "MessageRangeProof", &mut rng)
}

fn create_randomness_range_proof(randomness: &BigInt) -> Result<LargeRangeProof, &'static str> {
    let mut rng = thread_rng();
    create_large_range_proof_blocks(randomness, 1024, "RandomnessRangeProof", &mut rng)
}

fn create_epsilon_range_proof(epsilon_tilde: &BigInt, e_bits: usize) -> Result<LargeRangeProof, &'static str> {
    let mut rng = thread_rng();
    create_bounded_range_proof(epsilon_tilde, e_bits - 1, e_bits, "EpsilonRangeProof", &mut rng)
}

fn create_xi_range_proof(xi_tilde: &BigInt, lm_bits: usize) -> Result<LargeRangeProof, &'static str> {
    let mut rng = thread_rng();
    create_bounded_range_proof(xi_tilde, lm_bits - 1, lm_bits, "XiRangeProof", &mut rng)
}


// Helper functions to verify individual range proofs for timing
fn verify_issuance_range_proofs(
    message_range_proof: &LargeRangeProof,
    randomness_range_proof: &LargeRangeProof,
) -> bool {
    let message_verification = verify_large_range_proof_blocks(message_range_proof, "MessageRangeProof");
    let randomness_verification = verify_large_range_proof_blocks(randomness_range_proof, "RandomnessRangeProof");
    message_verification && randomness_verification
}

fn verify_epsilon_range_proof(epsilon_range_proof: &LargeRangeProof, e_bits: usize) -> bool {
    verify_bounded_range_proof(epsilon_range_proof, e_bits - 1, e_bits, "EpsilonRangeProof")
}

fn verify_xi_range_proof(xi_range_proof: &LargeRangeProof, lm_bits: usize) -> bool {
    verify_bounded_range_proof(xi_range_proof, lm_bits - 1, lm_bits, "XiRangeProof")
}


// Replicated helper functions from lib.rs since they're private
fn create_large_range_proof_blocks(
    value: &BigInt,
    total_bits: usize,
    transcript_label: &str,
    rng: &mut impl Rng,
) -> Result<LargeRangeProof, &'static str> {
    // Check if value fits in the specified bit range
    if value.bits() > total_bits as u64 {
        return Err("Value exceeds specified range");
    }
    
    // Calculate how many 64-bit blocks we need
    let block_count = (total_bits + 63) / 64;  // Round up division
    let mut block_proofs = Vec::with_capacity(block_count);
    let mut block_commitments = Vec::with_capacity(block_count);
    
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(64, 1);
    
    // Create a proof for each 64-bit block
    for block_idx in 0..block_count {
        let block_start_bit = block_idx * 64;
        let block_end_bit = std::cmp::min(block_start_bit + 64, total_bits);
        let block_bits = block_end_bit - block_start_bit;
        
        // Extract the 64-bit block from the value
        let block_value = extract_bit_block(value, block_start_bit, block_bits)?;
        
        // Create transcript for this block  
        let mut transcript = {
            let label = format!("{}_{}", transcript_label, block_idx);
            let label_bytes = label.as_bytes();
            let mut t = Transcript::new(b"RangeProof");
            t.append_message(b"block_label", label_bytes);
            t
        };
        
        // Create range proof for this block
        let proof_bits = if block_bits <= 8 { 8 }
        else if block_bits <= 16 { 16 }
        else if block_bits <= 32 { 32 }
        else { 64 };
        
        let (block_proof, commitment) = RangeProof::prove_single(
            &bp_gens,
            &pc_gens,
            &mut transcript,
            block_value,
            &Scalar::from(rng.gen::<u64>()),
            proof_bits,
        ).map_err(|_| "Failed to create block range proof")?;
        
        block_proofs.push(block_proof);
        block_commitments.push(commitment.as_bytes().to_vec());
    }
    
    Ok(LargeRangeProof {
        block_proofs,
        block_commitments,
        block_count,
        total_bits,
    })
}

fn create_bounded_range_proof(
    value: &BigInt,
    min_bits: usize,
    max_bits: usize,
    transcript_label: &str,
    rng: &mut impl Rng,
) -> Result<LargeRangeProof, &'static str> {
    // Check bounds: value should be in [2^min_bits, 2^max_bits)
    let min_value = BigInt::from(1u64) << min_bits;
    let max_value = BigInt::from(1u64) << max_bits;
    
    if value < &min_value || value >= &max_value {
        return Err("Value not in specified bounded range");
    }
    
    // Prove (value - 2^min_bits) ∈ [0, 2^max_bits - 2^min_bits)
    let shifted_value = value - &min_value;
    let range_size_bits = if max_bits == min_bits + 1 {
        min_bits  
    } else {
        max_bits
    };
    
    create_large_range_proof_blocks(&shifted_value, range_size_bits, transcript_label, rng)
}

fn extract_bit_block(value: &BigInt, start_bit: usize, num_bits: usize) -> Result<u64, &'static str> {
    // Right shift to get the desired block at the bottom
    let shifted = value >> start_bit;
    
    // Mask to keep only the desired number of bits
    let mask = if num_bits >= 64 {
        u64::MAX
    } else {
        (1u64 << num_bits) - 1
    };
    
    // Convert to u64 and apply mask
    use num_traits::ToPrimitive;
    let block_value = shifted.to_u64().unwrap_or(0) & mask;
    
    Ok(block_value)
}

fn verify_large_range_proof_blocks(
    large_proof: &LargeRangeProof,
    transcript_label: &str,
) -> bool {
    // Check that we have the expected number of blocks and commitments
    let expected_blocks = (large_proof.total_bits + 63) / 64;
    if large_proof.block_proofs.len() != expected_blocks ||
       large_proof.block_commitments.len() != expected_blocks ||
       large_proof.block_count != expected_blocks {
        return false;
    }
    
    let pc_gens = PedersenGens::default();
    let bp_gens = BulletproofGens::new(64, 1);
    
    // Verify each block proof with its stored commitment
    for (block_idx, (block_proof, commitment_bytes)) in 
        large_proof.block_proofs.iter().zip(large_proof.block_commitments.iter()).enumerate() {
        
        let block_start_bit = block_idx * 64;
        let block_end_bit = std::cmp::min(block_start_bit + 64, large_proof.total_bits);
        let block_bits = block_end_bit - block_start_bit;
        
        // Use the same power-of-2 logic as proof generation
        let proof_bits = if block_bits <= 8 { 8 }
        else if block_bits <= 16 { 16 }
        else if block_bits <= 32 { 32 }
        else { 64 };
        
        // Recreate transcript for this block (must match proving)
        let mut transcript = {
            let label = format!("{}_{}", transcript_label, block_idx);
            let label_bytes = label.as_bytes();
            let mut t = Transcript::new(b"RangeProof");
            t.append_message(b"block_label", label_bytes);
            t
        };
        
        // Deserialize the stored commitment
        use curve25519_dalek_ng::ristretto::CompressedRistretto;
        let commitment = if commitment_bytes.len() == 32 {
            let mut bytes = [0u8; 32];
            bytes.copy_from_slice(commitment_bytes);
            CompressedRistretto(bytes)
        } else {
            return false;
        };
        
        // Verify this block's range proof using the same proof_bits as generation
        let verification_result = block_proof.verify_single(
            &bp_gens,
            &pc_gens,
            &mut transcript,
            &commitment,
            proof_bits,
        );
        
        if verification_result.is_err() {
            return false;
        }
    }
    
    true
}

fn verify_bounded_range_proof(
    large_proof: &LargeRangeProof,
    _min_bits: usize,
    _max_bits: usize,
    transcript_label: &str,
) -> bool {
    verify_large_range_proof_blocks(large_proof, transcript_label)
}