use std::time::Instant;
use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
use curve25519_dalek_ng::scalar::Scalar;
use merlin::Transcript;
use rand::{thread_rng, Rng};

fn main() {
    println!("=== Bulletproof Range Proof Performance Benchmark ===\n");
    
    let mut rng = thread_rng();
    let pc_gens = PedersenGens::default();
    
    // Test ranges: (0, 2^8), (0, 2^16), (0, 2^32), (0, 2^64)
    let test_ranges = vec![8, 16, 32, 64];
    
    for &bits in &test_ranges {
        println!("Testing range (0, 2^{}) with {} bits:", bits, bits);
        
        // Generate bulletproof generators for this bit range
        let bp_gens = BulletproofGens::new(bits, 1);
        
        // Generate a random value within the range [0, 2^bits)
        let max_value = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
        let value = rng.gen_range(1..=max_value);
        let blinding = Scalar::from(rng.gen::<u64>());
        
        println!("  Test value: {} (bits used: {})", value, (64 - value.leading_zeros()) as usize);
        
        // Measure proof generation time
        let start = Instant::now();
        let mut transcript = Transcript::new(b"RangeProof");
        let result = RangeProof::prove_single(
            &bp_gens,
            &pc_gens,
            &mut transcript,
            value,
            &blinding,
            bits,
        );
        let proof_time = start.elapsed();
        
        match result {
            Ok((proof, commitment)) => {
                println!("  ✓ Proof generation: {:?}", proof_time);
                
                // Measure verification time
                let start = Instant::now();
                let mut transcript = Transcript::new(b"RangeProof");
                let verify_result = proof.verify_single(
                    &bp_gens,
                    &pc_gens,
                    &mut transcript,
                    &commitment,
                    bits,
                );
                let verify_time = start.elapsed();
                
                match verify_result {
                    Ok(_) => {
                        println!("  ✓ Proof verification: {:?}", verify_time);
                        println!("  Total time: {:?}", proof_time + verify_time);
                    }
                    Err(e) => {
                        println!("  ✗ Verification failed: {:?}", e);
                    }
                }
            }
            Err(e) => {
                println!("  ✗ Proof generation failed: {:?}", e);
            }
        }
        
        println!();
    }
    
    // Run multiple iterations for more accurate timing
    println!("=== Multiple Iterations Performance Test ===\n");
    let iterations = 10;
    
    for &bits in &test_ranges {
        println!("Range (0, 2^{}) - {} iterations:", bits, iterations);
        
        let bp_gens = BulletproofGens::new(bits, 1);
        let mut total_proof_time = std::time::Duration::new(0, 0);
        let mut total_verify_time = std::time::Duration::new(0, 0);
        let mut successful_proofs = 0;
        
        for i in 0..iterations {
            // Generate different values for each iteration
            let max_value = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
            let value = rng.gen_range(1..=max_value);
            let blinding = Scalar::from(rng.gen::<u64>());
            
            // Proof generation
            let start = Instant::now();
            let mut transcript = Transcript::new(b"RangeProof");
            let result = RangeProof::prove_single(
                &bp_gens,
                &pc_gens,
                &mut transcript,
                value,
                &blinding,
                bits,
            );
            let proof_time = start.elapsed();
            
            if let Ok((proof, commitment)) = result {
                total_proof_time += proof_time;
                
                // Proof verification
                let start = Instant::now();
                let mut transcript = Transcript::new(b"RangeProof");
                let verify_result = proof.verify_single(
                    &bp_gens,
                    &pc_gens,
                    &mut transcript,
                    &commitment,
                    bits,
                );
                let verify_time = start.elapsed();
                
                if verify_result.is_ok() {
                    total_verify_time += verify_time;
                    successful_proofs += 1;
                } else {
                    println!("  Iteration {} verification failed", i + 1);
                }
            } else {
                println!("  Iteration {} proof generation failed", i + 1);
            }
        }
        
        if successful_proofs > 0 {
            let avg_proof_time = total_proof_time / successful_proofs;
            let avg_verify_time = total_verify_time / successful_proofs;
            let avg_total_time = avg_proof_time + avg_verify_time;
            
            println!("  Successful proofs: {}/{}", successful_proofs, iterations);
            println!("  Average proof generation: {:?}", avg_proof_time);
            println!("  Average proof verification: {:?}", avg_verify_time);
            println!("  Average total time: {:?}", avg_total_time);
        } else {
            println!("  No successful proofs generated");
        }
        
        println!();
    }
    
    // Performance comparison summary
    println!("=== Performance Summary ===");
    println!("Range Size | Avg Proof Gen | Avg Verification | Avg Total");
    println!("-----------|---------------|------------------|----------");
    
    for &bits in &test_ranges {
        let bp_gens = BulletproofGens::new(bits, 1);
        let max_value = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
        let value = rng.gen_range(1..=max_value);
        let blinding = Scalar::from(rng.gen::<u64>());
        
        // Quick timing measurement for summary
        let start = Instant::now();
        let mut transcript = Transcript::new(b"RangeProof");
        if let Ok((proof, commitment)) = RangeProof::prove_single(
            &bp_gens,
            &pc_gens,
            &mut transcript,
            value,
            &blinding,
            bits,
        ) {
            let proof_time = start.elapsed();
            
            let start = Instant::now();
            let mut transcript = Transcript::new(b"RangeProof");
            if proof.verify_single(&bp_gens, &pc_gens, &mut transcript, &commitment, bits).is_ok() {
                let verify_time = start.elapsed();
                let total_time = proof_time + verify_time;
                
                println!("(0, 2^{:2}) | {:13?} | {:16?} | {:?}", 
                    bits, proof_time, verify_time, total_time);
            }
        }
    }
}