use cl_signature_rust::*;
use num_bigint::BigInt;
use rand::thread_rng;

fn main() {
    println!("Generating valid 1024-bit parameters...");
    
    // Generate parameters once
    // Generate smaller but valid parameters first to test the concept
    let (p_safe, q_safe) = generate_safe_prime_pair(1024); // 256-bit safe primes for faster generation
    let n = &p_safe * &q_safe;
    
    let mut rng = thread_rng();
    let a = generate_qr(&n, &mut rng);
    let b = generate_qr(&n, &mut rng);
    let c = generate_qr(&n, &mut rng);
    
    let public_key = PublicKey { n: n.clone(), a, b, c };
    let secret_key = SecretKey { p: p_safe.clone(), q: q_safe.clone() };
    
    println!("Generated parameters:");
    println!("n = {}", public_key.n);
    println!("p = {}", secret_key.p);
    println!("q = {}", secret_key.q);
    println!("a = {}", public_key.a);
    println!("b = {}", public_key.b);
    println!("c = {}", public_key.c);
    
    // Test these parameters work
    let message = BigInt::from(42u32);
    let signature = CLSignatureScheme::sign(&public_key, &secret_key, &message);
    let valid = CLSignatureScheme::verify(&public_key, &signature, &message);
    
    println!("\nParameter validation:");
    println!("Test message: {}", message);
    println!("Signature valid: {}", valid);
    
    if valid {
        println!("\n✓ Parameters are valid! Copy these to constants.rs");
        
        println!("\n// Add these to constants.rs:");
        println!("pub const FIXED_N: &str = \"{}\";", public_key.n);
        println!("pub const FIXED_P: &str = \"{}\";", secret_key.p);
        println!("pub const FIXED_Q: &str = \"{}\";", secret_key.q);
        println!("pub const FIXED_A: &str = \"{}\";", public_key.a);
        println!("pub const FIXED_B: &str = \"{}\";", public_key.b);
        println!("pub const FIXED_C: &str = \"{}\";", public_key.c);
    } else {
        println!("\n✗ Parameters are invalid! Need to regenerate.");
    }
}