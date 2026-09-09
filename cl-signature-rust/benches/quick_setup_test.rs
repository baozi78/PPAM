use std::time::Instant;
use cl_signature_rust::*;
use num_bigint::BigInt;

fn main() {
    println!("=== Quick CL Signature Setup Performance Test ===\n");
    
    println!("Testing optimized setup method (should be much faster than 60+ seconds):\n");
    
    // Test optimized setup method  
    let start = Instant::now();
    let (pk_opt, sk_opt) = CLSignatureScheme::setup_optimized();
    let optimized_time = start.elapsed();
    
    println!("\n=== Results ===");
    println!("Optimized setup completed in: {:?}", optimized_time);
    
    // Verify the keys work
    println!("\n=== Verification ===");
    println!("RSA modulus size: {} bits", pk_opt.n.bits());
    
    // Test a simple signature to verify correctness
    let message = BigInt::from(42u64);
    let signature = CLSignatureScheme::sign(&pk_opt, &sk_opt, &message);
    let is_valid = CLSignatureScheme::verify(&pk_opt, &signature, &message);
    
    println!("Keys are functional: {}", is_valid);
    
    println!("\n=== Performance Analysis ===");
    if optimized_time.as_secs() < 30 {
        println!("✓ Excellent performance! Significantly faster than original 60+ seconds");
    } else if optimized_time.as_secs() < 60 {
        println!("✓ Good improvement! Still faster than original method");
    } else {
        println!("⚠ Performance similar to original. Further optimization may be needed.");
    }
    
    println!("\nOptimizations used:");
    println!("- 6k±1 form candidate generation");
    println!("- Extended small prime sieve (97 primes vs 14)");
    println!("- Reduced Miller-Rabin rounds (10 vs 20)");
    println!("- Built-in modular exponentiation");
    println!("- Optimized quadratic residue generation");
}