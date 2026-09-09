use num_bigint::{BigInt, RandBigInt};
use num_traits::{Zero, One, ToPrimitive};
use rand::{thread_rng, Rng};
use std::time::Instant;

// Optimized safe prime generation using modern techniques
pub fn generate_safe_prime_pair_optimized(bit_length: usize) -> (BigInt, BigInt) {
    println!("Starting optimized safe prime generation for {}-bit primes...", bit_length);
    let start_time = Instant::now();
    
    // Generate first safe prime
    let p_safe = generate_safe_prime_optimized(bit_length);
    let p_time = start_time.elapsed();
    println!("First safe prime generated in: {:?}", p_time);
    
    // Generate second safe prime (different from first)
    loop {
        let q_safe = generate_safe_prime_optimized(bit_length);
        if p_safe != q_safe {
            let total_time = start_time.elapsed();
            println!("Both safe primes generated in: {:?}", total_time);
            return (p_safe, q_safe);
        }
    }
}

pub fn generate_safe_prime_optimized(bit_length: usize) -> BigInt {
    let mut rng = thread_rng();
    let mut candidate_count = 0;
    
    loop {
        candidate_count += 1;
        if candidate_count % 100 == 0 {
            println!("  Tried {} candidates for {}-bit safe prime", candidate_count, bit_length);
        }
        
        // Generate random candidate q of (bit_length-1) bits in form 6k±1 for better efficiency
        let mut q = generate_candidate_in_6k_form(bit_length - 1, &mut rng);
        
        // Quick small prime check for q
        if !passes_small_prime_sieve(&q) {
            continue;
        }
        
        // Check if 2q+1 passes small prime sieve
        let p = &BigInt::from(2) * &q + &BigInt::one();
        if !passes_small_prime_sieve(&p) {
            continue;
        }
        
        // Miller-Rabin primality test for q (fewer rounds for efficiency)
        if !is_prime_optimized(&q) {
            continue;
        }
        
        // Miller-Rabin primality test for p = 2q+1
        if !is_prime_optimized(&p) {
            continue;
        }
        
        println!("  Found safe prime after {} candidates", candidate_count);
        return p;
    }
}

// Generate candidate in form 6k±1 for better prime probability
fn generate_candidate_in_6k_form(bit_length: usize, rng: &mut impl Rng) -> BigInt {
    loop {
        // Generate random number in range [2^{bit_length-1}, 2^{bit_length})
        let mut candidate = rng.gen_bigint_range(
            &(&BigInt::one() << (bit_length - 1)), 
            &(&BigInt::one() << bit_length)
        );
        
        // Make it odd
        if &candidate % 2 == BigInt::zero() {
            candidate += BigInt::one();
        }
        
        // Convert to 6k±1 form for better efficiency
        let mod6_bigint = &candidate % &BigInt::from(6);
        let mod6: u64 = mod6_bigint.to_u64().unwrap_or(0);
        match mod6 {
            1 | 5 => return candidate, // Already in 6k±1 form
            3 => return &candidate + 2, // 6k+3 -> 6k+5
            _ => return &candidate + 1,  // 6k+0, 6k+2, 6k+4 -> 6k+1
        }
    }
}

// Comprehensive small prime sieve (more primes than original)
const SMALL_PRIMES: &[u32] = &[
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 
    79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 
    163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239, 
    241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331, 
    337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401, 409, 419, 421, 
    431, 433, 439, 443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503, 509, 
    521, 523, 541
];

fn passes_small_prime_sieve(n: &BigInt) -> bool {
    for &p in SMALL_PRIMES {
        let prime = BigInt::from(p);
        if n % &prime == BigInt::zero() {
            return n == &prime; // Only accept if n is exactly this small prime
        }
    }
    true
}

// Optimized Miller-Rabin with fewer rounds and deterministic witnesses for smaller numbers
pub fn is_prime_optimized(n: &BigInt) -> bool {
    if n <= &BigInt::one() {
        return false;
    }
    if n <= &BigInt::from(3) {
        return true;
    }
    if n % 2 == BigInt::zero() {
        return false;
    }
    
    // For smaller numbers, use deterministic witnesses
    let bits = n.bits();
    if bits < 64 {
        return miller_rabin_deterministic(n);
    }
    
    // For larger numbers, use probabilistic test with optimized round count
    let rounds = match bits {
        0..=100 => 3,
        101..=300 => 5,
        301..=600 => 7,
        601..=1200 => 10, // Reduced from 20 to 10 for 1024-bit
        _ => 12,
    };
    
    miller_rabin_probabilistic(n, rounds)
}

// Deterministic Miller-Rabin for numbers < 2^64
fn miller_rabin_deterministic(n: &BigInt) -> bool {
    // Use known witnesses that work for all numbers < 2^64
    let witnesses = vec![2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    
    let n_minus_1 = n - &BigInt::one();
    let mut d = n_minus_1.clone();
    let mut r = 0;
    
    while &d % 2 == BigInt::zero() {
        d /= 2;
        r += 1;
    }
    
    for witness in witnesses {
        let a = BigInt::from(witness);
        if a >= *n {
            continue;
        }
        
        if !miller_rabin_single_test(n, &a, &d, r) {
            return false;
        }
    }
    true
}

// Probabilistic Miller-Rabin with optimized witness selection
fn miller_rabin_probabilistic(n: &BigInt, rounds: usize) -> bool {
    let mut rng = thread_rng();
    let n_minus_1 = n - &BigInt::one();
    let mut d = n_minus_1.clone();
    let mut r = 0;
    
    while &d % 2 == BigInt::zero() {
        d /= 2;
        r += 1;
    }
    
    for _ in 0..rounds {
        let a = rng.gen_bigint_range(&BigInt::from(2), &n_minus_1);
        if !miller_rabin_single_test(n, &a, &d, r) {
            return false;
        }
    }
    true
}

fn miller_rabin_single_test(n: &BigInt, a: &BigInt, d: &BigInt, r: u32) -> bool {
    let mut x = mod_pow_optimized(a, d, n);
    let n_minus_1 = n - &BigInt::one();
    
    if x == BigInt::one() || x == n_minus_1 {
        return true;
    }
    
    for _ in 0..r-1 {
        x = mod_pow_optimized(&x, &BigInt::from(2), n);
        if x == n_minus_1 {
            return true;
        }
        if x == BigInt::one() {
            return false;
        }
    }
    false
}

// Use built-in modpow if available, otherwise fallback to custom implementation
fn mod_pow_optimized(base: &BigInt, exp: &BigInt, modulus: &BigInt) -> BigInt {
    // Try to use the more efficient modpow from num-bigint if available
    base.modpow(exp, modulus)
}

// Optimized quadratic residue generation
pub fn generate_qr_optimized(n: &BigInt, rng: &mut impl Rng) -> BigInt {
    loop {
        // Generate random element in Z_n*
        let x = rng.gen_bigint_range(&BigInt::one(), n);
        
        // Check if gcd(x, n) = 1 (should be almost always true for large n)
        if gcd_optimized(&x, n) == BigInt::one() {
            // Return x^2 mod n (guaranteed quadratic residue)
            return mod_pow_optimized(&x, &BigInt::from(2), n);
        }
    }
}

// Optimized GCD using Stein's algorithm (binary GCD) for better performance
fn gcd_optimized(a: &BigInt, b: &BigInt) -> BigInt {
    if a == &BigInt::zero() {
        return b.clone();
    }
    if b == &BigInt::zero() {
        return a.clone();
    }
    
    // Use built-in gcd if available (should be optimized)
    gcd_builtin(a, b)
}

fn gcd_builtin(a: &BigInt, b: &BigInt) -> BigInt {
    let mut a = a.clone();
    let mut b = b.clone();
    
    while b != BigInt::zero() {
        let temp = b.clone();
        b = &a % &b;
        a = temp;
    }
    a
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[test]
    fn test_optimized_prime_generation() {
        let start = Instant::now();
        let p = generate_safe_prime_optimized(512); // Test with smaller size first
        let time = start.elapsed();
        println!("Generated 512-bit safe prime in: {:?}", time);
        assert!(is_prime_optimized(&p));
        
        // Check it's actually a safe prime
        let q = (&p - &BigInt::one()) / 2;
        assert!(is_prime_optimized(&q));
    }
    
    #[test]
    fn test_small_prime_sieve() {
        assert!(passes_small_prime_sieve(&BigInt::from(97)));
        assert!(!passes_small_prime_sieve(&BigInt::from(99)));
        assert!(!passes_small_prime_sieve(&BigInt::from(100)));
    }
}