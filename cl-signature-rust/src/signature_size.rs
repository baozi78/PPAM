use crate::*;
use num_bigint::BigInt;

impl SignatureProof {
    /// Calculate the size of SignatureProof without range proofs
    pub fn size_without_range_proofs(&self) -> usize {
        let mut size = 0;
        
        // Each BigInt field (converted to bytes)
        size += self.c_v.to_bytes_be().1.len();        // c_v commitment
        size += self.c_w.to_bytes_be().1.len();        // c_w commitment  
        size += self.c_x.to_bytes_be().1.len();        // c_x message commitment
        size += self.challenge.to_bytes_be().1.len();  // Fiat-Shamir challenge
        
        // ZK proof responses
        size += self.z_alpha.to_bytes_be().1.len();    // Response for α = r_w
        size += self.z_beta.to_bytes_be().1.len();     // Response for β = ε·r_w  
        size += self.z_gamma.to_bytes_be().1.len();    // Response for γ = r_x
        size += self.z_epsilon.to_bytes_be().1.len();  // Response for ε = e
        size += self.z_xi.to_bytes_be().1.len();       // Response for ξ = x
        size += self.z_sigma.to_bytes_be().1.len();    // Response for σ = s + ε·w
        size += self.z_nu.to_bytes_be().1.len();       // Response for ν = w
        
        // Commitment bases and tag
        size += self.g.to_bytes_be().1.len();          // Base g
        size += self.h.to_bytes_be().1.len();          // Base h  
        size += self.tag.to_bytes_be().1.len();        // Tag = g^m
        size += self.t5.to_bytes_be().1.len();         // Commitment T5
        
        size
    }
    
    /// Calculate the size of range proofs (epsilon_range_proof and xi_range_proof)
    pub fn range_proofs_size(&self) -> usize {
        let epsilon_size = self.calculate_large_range_proof_size(&self.epsilon_range_proof);
        let xi_size = self.calculate_large_range_proof_size(&self.xi_range_proof);
        epsilon_size + xi_size
    }
    
    /// Calculate the total size including range proofs
    pub fn total_size(&self) -> usize {
        self.size_without_range_proofs() + self.range_proofs_size()
    }
    
    /// Calculate size of a single LargeRangeProof
    pub fn calculate_large_range_proof_size(&self, proof: &LargeRangeProof) -> usize {
        let mut size = 0;
        
        // Block proofs - each RangeProof serialization
        for block_proof in &proof.block_proofs {
            size += block_proof.to_bytes().len();
        }
        
        // Block commitments - each is 32 bytes (compressed Ristretto point)
        for commitment in &proof.block_commitments {
            size += commitment.len(); // Should be 32 bytes each
        }
        
        // Metadata
        size += std::mem::size_of::<usize>(); // block_count
        size += std::mem::size_of::<usize>(); // total_bits
        
        size
    }
    
    /// Print detailed size breakdown
    pub fn print_size_breakdown(&self) {
        println!("=== SignatureProof Size Breakdown ===");
        
        // Core signature proof components (without range proofs)
        let core_size = self.size_without_range_proofs();
        println!("Core signature proof (without range proofs): {} bytes", core_size);
        
        // Detailed breakdown of core components
        println!("\nCore components:");
        println!("  c_v: {} bytes", self.c_v.to_bytes_be().1.len());
        println!("  c_w: {} bytes", self.c_w.to_bytes_be().1.len());
        println!("  c_x: {} bytes", self.c_x.to_bytes_be().1.len());
        println!("  challenge: {} bytes", self.challenge.to_bytes_be().1.len());
        println!("  z_alpha: {} bytes", self.z_alpha.to_bytes_be().1.len());
        println!("  z_beta: {} bytes", self.z_beta.to_bytes_be().1.len());
        println!("  z_gamma: {} bytes", self.z_gamma.to_bytes_be().1.len());
        println!("  z_epsilon: {} bytes", self.z_epsilon.to_bytes_be().1.len());
        println!("  z_xi: {} bytes", self.z_xi.to_bytes_be().1.len());
        println!("  z_sigma: {} bytes", self.z_sigma.to_bytes_be().1.len());
        println!("  z_nu: {} bytes", self.z_nu.to_bytes_be().1.len());
        println!("  g: {} bytes", self.g.to_bytes_be().1.len());
        println!("  h: {} bytes", self.h.to_bytes_be().1.len());
        println!("  tag: {} bytes", self.tag.to_bytes_be().1.len());
        println!("  t5: {} bytes", self.t5.to_bytes_be().1.len());
        
        // Range proofs breakdown
        let epsilon_size = self.calculate_large_range_proof_size(&self.epsilon_range_proof);
        let xi_size = self.calculate_large_range_proof_size(&self.xi_range_proof);
        
        println!("\nRange proofs:");
        println!("  epsilon_range_proof: {} bytes", epsilon_size);
        println!("    - {} blocks", self.epsilon_range_proof.block_count);
        println!("    - {} total bits", self.epsilon_range_proof.total_bits);
        
        println!("  xi_range_proof: {} bytes", xi_size);
        println!("    - {} blocks", self.xi_range_proof.block_count);
        println!("    - {} total bits", self.xi_range_proof.total_bits);
        
        let range_proofs_total = epsilon_size + xi_size;
        println!("  Total range proofs: {} bytes", range_proofs_total);
        
        // Total size
        let total_size = core_size + range_proofs_total;
        println!("\n=== SUMMARY ===");
        println!("Core signature proof (without range proofs): {} bytes", core_size);
        println!("Range proofs (epsilon + xi): {} bytes", range_proofs_total);
        println!("Total signature proof size: {} bytes", total_size);
        println!("Range proofs overhead: {:.1}%", (range_proofs_total as f64 / total_size as f64) * 100.0);
    }
}