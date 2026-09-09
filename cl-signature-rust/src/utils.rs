use num_bigint::{BigInt, RandBigInt};
use num_traits::{Zero, One};
use rand::{Rng, thread_rng};
use sha2::{Sha256, Digest};

pub fn generate_safe_prime_pair(bit_length: usize) -> (BigInt, BigInt) {
    loop {
        let p_safe = generate_safe_prime(bit_length);
        let q_safe = generate_safe_prime(bit_length);
        
        if p_safe != q_safe {
            return (p_safe, q_safe);
        }
    }
}

pub fn generate_safe_prime(bit_length: usize) -> BigInt {
    let _rng = thread_rng();
    
    loop {
        // First generate a probable prime q of (bit_length-1) bits
        let q = generate_probable_prime(bit_length - 1);
        
        // Then compute p = 2q + 1
        let p: BigInt = &BigInt::from(2) * &q + &BigInt::one();
        
        // Check if p is the right bit length and is prime
        if p.bits() as usize == bit_length && is_prime(&p) {
            return p;
        }
    }
}

pub fn generate_probable_prime(bit_length: usize) -> BigInt {
    let mut rng = thread_rng();
    
    loop {
        // Generate random odd number in range [2^{bit_length-1}, 2^{bit_length})
        let mut candidate = rng.gen_bigint_range(
            &(&BigInt::one() << (bit_length - 1)), 
            &(&BigInt::one() << bit_length)
        );
        
        // Make sure it's odd
        if &candidate % 2 == BigInt::zero() {
            candidate += BigInt::one();
        }
        
        // Ensure it's not divisible by small primes (sieve)
        let small_primes = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47];
        let mut skip = false;
        for &p in &small_primes {
            if &candidate % p == BigInt::zero() && candidate != BigInt::from(p) {
                skip = true;
                break;
            }
        }
        
        if skip {
            continue;
        }
        
        // Check if it's prime with Miller-Rabin
        if is_prime(&candidate) {
            return candidate;
        }
    }
}

pub fn is_prime(n: &BigInt) -> bool {
    if n <= &BigInt::one() {
        return false;
    }
    if n <= &(BigInt::from(3)) {
        return true;
    }
    if n % 2 == BigInt::zero() || n % 3 == BigInt::zero() {
        return false;
    }
    
    // Quick divisibility test for small primes
    let small_primes = [5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47];
    for &p in &small_primes {
        if n % p == BigInt::zero() {
            return n == &BigInt::from(p);
        }
    }
    
    // Miller-Rabin test with more rounds for 1024-bit numbers
    let rounds = if n.bits() > 512 { 20 } else { 10 };
    miller_rabin_rounds(n, rounds)
}

fn miller_rabin_rounds(n: &BigInt, rounds: usize) -> bool {
    let mut rng = thread_rng();
    let n_minus_1 = n - BigInt::one();
    let mut d = n_minus_1.clone();
    let mut r = 0;
    
    // Write n-1 = d * 2^r
    while &d % 2 == BigInt::zero() {
        d /= 2;
        r += 1;
    }
    
    // Test with random witnesses
    for _ in 0..rounds {
        let a = rng.gen_bigint_range(&BigInt::from(2), &(n - 1));
        let mut x = mod_pow(&a, &d, n);
        
        if x == BigInt::one() || x == n_minus_1 {
            continue;
        }
        
        let mut composite = true;
        for _ in 0..r-1 {
            x = mod_pow(&x, &BigInt::from(2), n);
            if x == n_minus_1 {
                composite = false;
                break;
            }
        }
        
        if composite {
            return false;
        }
    }
    
    true
}

fn miller_rabin_test(n: &BigInt, witnesses: &[i32]) -> bool {
    let n_minus_1 = n - BigInt::one();
    let mut d = n_minus_1.clone();
    let mut r = 0;
    
    // Write n-1 = d * 2^r
    while &d % 2 == BigInt::zero() {
        d /= 2;
        r += 1;
    }
    
    for &witness in witnesses {
        let a = BigInt::from(witness);
        if a >= *n {
            continue;
        }
        
        let mut x = mod_pow(&a, &d, n);
        if x == BigInt::one() || x == n_minus_1 {
            continue;
        }
        
        let mut composite = true;
        for _ in 0..r-1 {
            x = mod_pow(&x, &BigInt::from(2), n);
            if x == n_minus_1 {
                composite = false;
                break;
            }
        }
        
        if composite {
            return false;
        }
    }
    
    true
}

pub fn mod_pow(base: &BigInt, exp: &BigInt, modulus: &BigInt) -> BigInt {
    if modulus == &BigInt::one() {
        return BigInt::zero();
    }
    
    let mut result = BigInt::one();
    let mut base = base % modulus;
    let mut exp = exp.clone();
    
    while exp > BigInt::zero() {
        if &exp % 2 == BigInt::one() {
            result = (result * &base) % modulus;
        }
        exp >>= 1;
        base = (&base * &base) % modulus;
    }
    
    result
}

pub fn generate_qr(n: &BigInt, rng: &mut impl Rng) -> BigInt {
    loop {
        let candidate = rng.gen_bigint_range(&BigInt::one(), n);
        let squared = (&candidate * &candidate) % n;
        if gcd(&squared, n) == BigInt::one() {
            return squared;
        }
    }
}

pub fn gcd(a: &BigInt, b: &BigInt) -> BigInt {
    if b == &BigInt::zero() {
        a.clone()
    } else {
        gcd(b, &(a % b))
    }
}

pub fn extended_gcd(a: &BigInt, b: &BigInt) -> (BigInt, BigInt, BigInt) {
    if b == &BigInt::zero() {
        (a.clone(), BigInt::one(), BigInt::zero())
    } else {
        let (g, y, x) = extended_gcd(b, &(a % b));
        (g, x.clone(), y - (a / b) * x)
    }
}

pub fn mod_inverse(a: &BigInt, m: &BigInt) -> Option<BigInt> {
    let (g, x, _) = extended_gcd(a, m);
    if g != BigInt::one() {
        None
    } else {
        Some(((x % m) + m) % m)
    }
}

pub fn generate_random_prime(start_bits: usize, range_bits: usize) -> BigInt {
    let mut rng = thread_rng();
    let start = &BigInt::one() << start_bits;
    let range = &BigInt::one() << range_bits;
    
    loop {
        let candidate = &start + rng.gen_bigint_range(&BigInt::zero(), &range);
        if is_prime(&candidate) && candidate > BigInt::one() {
            return candidate;
        }
    }
}

pub fn mod_root(base: &BigInt, exponent: &BigInt, modulus: &BigInt, sk: &crate::SecretKey) -> BigInt {
    // For RSA modulus n = pq, compute base^{1/exponent} mod n
    // This requires knowing the factorization (secret key)
    
    let phi_n = (&sk.p - BigInt::one()) * (&sk.q - BigInt::one());
    
    // Compute modular inverse of exponent mod φ(n)
    let inv_exp = mod_inverse(exponent, &phi_n).expect("Exponent should be invertible");
    
    // Compute base^{inv_exp} mod n
    mod_pow(base, &inv_exp, modulus)
}

pub fn generate_commitment_proof(
    pk: &crate::PublicKey,
    message: &BigInt, 
    randomness: &BigInt,
    commitment: &BigInt
) -> Vec<BigInt> {
    let mut rng = thread_rng();
    
    // Simple Schnorr-like proof that commitment is well-formed
    // In practice, this would be a more sophisticated zero-knowledge proof
    
    // Generate random values for proof
    let r_m = rng.gen_bigint_range(&BigInt::zero(), &(&BigInt::one() << 256));
    let r_r = rng.gen_bigint_range(&BigInt::zero(), &(&BigInt::one() << 256));
    
    // Compute temporary commitment
    let temp_commit = mod_pow(&pk.a, &r_m, &pk.n) * mod_pow(&pk.b, &r_r, &pk.n) % &pk.n;
    
    // Generate challenge using Fiat-Shamir
    let challenge = generate_challenge(&[commitment, &temp_commit, &pk.n]);
    
    // Compute responses
    let z_m = &r_m + &challenge * message;
    let z_r = &r_r + &challenge * randomness;
    
    vec![temp_commit, challenge, z_m, z_r]
}

pub fn verify_commitment_proof(
    pk: &crate::PublicKey,
    commitment: &BigInt,
    proof: &[BigInt]
) -> bool {
    if proof.len() != 4 {
        return false;
    }
    
    let temp_commit = &proof[0];
    let challenge = &proof[1]; 
    let z_m = &proof[2];
    let z_r = &proof[3];
    
    // Verify challenge
    let challenge_check = generate_challenge(&[commitment, temp_commit, &pk.n]);
    if challenge_check != *challenge {
        return false;
    }
    
    // Verify proof equation: a^{z_m} * b^{z_r} = temp_commit * commitment^challenge
    let lhs = mod_pow(&pk.a, z_m, &pk.n) * mod_pow(&pk.b, z_r, &pk.n) % &pk.n;
    let rhs = temp_commit * mod_pow(commitment, challenge, &pk.n) % &pk.n;
    
    lhs == rhs
}

pub fn generate_challenge(inputs: &[&BigInt]) -> BigInt {
    let mut hasher = Sha256::new();
    
    for input in inputs {
        hasher.update(input.to_bytes_be().1);
    }
    
    let hash = hasher.finalize();
    BigInt::from_bytes_be(num_bigint::Sign::Plus, &hash[..])
}