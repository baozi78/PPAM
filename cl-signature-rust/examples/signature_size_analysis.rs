use cl_signature_rust::*;
use num_bigint::BigInt;
use num_traits::Zero;

fn main() {
    println!("=== CL Signature Size Analysis ===\n");

    // Setup using fixed parameters for consistent results
    let (pk, sk) = CLSignatureScheme::setup_fixed();
    println!("Using fixed RSA parameters for consistent results");
    println!("RSA modulus size: {} bits\n", pk.n.bits());

    // Create a test message
    let message = BigInt::from(12345u32);
    let message_randomness = BigInt::from(67890u32);

    println!("Test message: {}", message);
    println!("Message randomness: {}\n", message_randomness);

    // Sign the message
    let signature = CLSignatureScheme::sign(&pk, &sk, &message);
    println!("Signature created:");
    println!("  e: {} bits", signature.e.bits());
    println!("  s: {} bits", signature.s.bits());
    println!("  v: {} bits", signature.v.bits());

    // Calculate signature size (standard signature without proofs)
    let sig_e_size = signature.e.to_bytes_be().1.len();
    let sig_s_size = signature.s.to_bytes_be().1.len();
    let sig_v_size = signature.v.to_bytes_be().1.len();
    let basic_signature_size = sig_e_size + sig_s_size + sig_v_size;
    
    println!("\n=== Basic Signature Size ===");
    println!("  e: {} bytes", sig_e_size);
    println!("  s: {} bytes", sig_s_size);
    println!("  v: {} bytes", sig_v_size);
    println!("  Total: {} bytes\n", basic_signature_size);

    // Generate signature proof (zero-knowledge proof of signature knowledge)
    println!("Generating signature knowledge proof...");
    let revealed_attrs = vec![];  // No revealed attributes
    let hidden_attrs = vec![0];   // One hidden attribute (the message)
    
    let proof = CLSignatureScheme::prove_signature_knowledge(
        &pk,
        &signature,
        &message,
        &message_randomness,
        &revealed_attrs,
        &hidden_attrs,
    );
    
    println!("Signature proof generated successfully!\n");

    // Analyze proof size
    proof.print_size_breakdown();
    
    println!("\n=== FINAL SUMMARY ===");
    println!("Basic signature size: {} bytes", basic_signature_size);
    println!("Signature proof without range proofs: {} bytes", proof.size_without_range_proofs());
    println!("Signature proof with range proofs: {} bytes", proof.total_size());
    
    let range_proof_size = proof.range_proofs_size();
    let core_proof_size = proof.size_without_range_proofs();
    
    println!("\n=== SIZE COMPARISON ===");
    println!("Core signature proof: {} bytes", core_proof_size);
    println!("Range proofs (epsilon + xi): {} bytes", range_proof_size);
    println!("Range proof overhead: {:.1}%", (range_proof_size as f64 / proof.total_size() as f64) * 100.0);
    
    println!("\n=== RANGE PROOF DETAILS ===");
    println!("Epsilon range proof ({} bits): {} bytes", 
             proof.epsilon_range_proof.total_bits,
             proof.calculate_large_range_proof_size(&proof.epsilon_range_proof));
    println!("Xi range proof ({} bits): {} bytes", 
             proof.xi_range_proof.total_bits,
             proof.calculate_large_range_proof_size(&proof.xi_range_proof));
}