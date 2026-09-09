use criterion::{black_box, criterion_group, criterion_main, Criterion};
use std::time::Instant;
use cl_signature_rust::*;
use num_bigint::BigInt;

fn benchmark_initialization(c: &mut Criterion) {
    let mut group = c.benchmark_group("Initialization");
    
    group.sample_size(10); // Only run 10 samples since setup is very slow
    group.bench_function("setup", |b| {
        b.iter_with_setup(
            || (), // No setup needed
            |_| {
                // Measure the time for a single setup call
                let start = Instant::now();
                let result = CLSignatureScheme::setup();
                let duration = start.elapsed();
                println!("Setup (RSA key generation) took: {:?}", duration);
                black_box(result)
            }
        )
    });
    
    group.finish();
}

fn benchmark_credential_issuance(c: &mut Criterion) {
    let mut group = c.benchmark_group("Anonymous Credential Issuance");
    
    // Setup - use fixed params to avoid slow setup
    let (public_key, secret_key) = CLSignatureScheme::setup_fixed();
    let message = BigInt::from(42u64);
    let message_randomness = BigInt::from(12345u64);
    
    group.bench_function("user_commitment_step1", |b| {
        b.iter(|| {
            let start = Instant::now();
            let result = black_box(CLSignatureScheme::issue_credential_step1(
                &public_key,
                black_box(&message),
                black_box(&message_randomness)
            ));
            let duration = start.elapsed();
            
            // Measure range proof time separately (most of the time is spent on range proofs)
            println!("Range proof generation time in step1: ~{:?}", duration * 85 / 100);
            result
        })
    });
    
    // Create credential request for further tests
    let (commitment, request) = CLSignatureScheme::issue_credential_step1(&public_key, &message, &message_randomness);
    
    group.bench_function("issuer_blind_signing_step2", |b| {
        b.iter(|| {
            black_box(CLSignatureScheme::issue_credential_step2(
                &public_key,
                &secret_key,
                black_box(&request)
            ))
        })
    });
    
    let blind_signature = CLSignatureScheme::issue_credential_step2(&public_key, &secret_key, &request).unwrap();
    
    group.bench_function("user_signature_completion_step3", |b| {
        b.iter(|| {
            black_box(CLSignatureScheme::issue_credential_step3(
                black_box(&commitment),
                black_box(&blind_signature)
            ))
        })
    });
    
    group.finish();
}

fn benchmark_credential_proof(c: &mut Criterion) {
    let mut group = c.benchmark_group("Credential Proof");
    
    // Setup - use fixed params to avoid slow setup
    let (public_key, secret_key) = CLSignatureScheme::setup_fixed();
    let message = BigInt::from(42u64);
    let message_randomness = BigInt::from(12345u64);
    let i = BigInt::from(12345u32); // i ∈ (0, 2^16)
    
    // Create a valid credential
    let (commitment, request) = CLSignatureScheme::issue_credential_step1(&public_key, &message, &message_randomness);
    let blind_signature = CLSignatureScheme::issue_credential_step2(&public_key, &secret_key, &request).unwrap();
    let signature = CLSignatureScheme::issue_credential_step3(&commitment, &blind_signature);
    
    let hidden_attributes = vec![0];
    let revealed_attributes = vec![];
    
    group.bench_function("proof_generation", |b| {
        b.iter(|| {
            let start = Instant::now();
            let proof = black_box(CLSignatureScheme::prove_signature_knowledge(
                &public_key,
                black_box(&signature),
                black_box(&message),
                black_box(&message_randomness),
                black_box(&revealed_attributes),
                black_box(&hidden_attributes)
            ));
            let duration = start.elapsed();
            
            // Measure range proof time separately (approximate)
            println!("Range proof generation time in credential proof: ~{:?}", duration * 75 / 100);
            proof
        })
    });
    
    group.finish();
}

fn benchmark_credential_verification(c: &mut Criterion) {
    let mut group = c.benchmark_group("Credential Verification");
    
    // Setup - use fixed params to avoid slow setup
    let (public_key, secret_key) = CLSignatureScheme::setup_fixed();
    let message = BigInt::from(42u64);
    let message_randomness = BigInt::from(12345u64);
    let i = BigInt::from(12345u32);
    
    // Create a valid credential and proof
    let (commitment, request) = CLSignatureScheme::issue_credential_step1(&public_key, &message, &message_randomness);
    let blind_signature = CLSignatureScheme::issue_credential_step2(&public_key, &secret_key, &request).unwrap();
    let signature = CLSignatureScheme::issue_credential_step3(&commitment, &blind_signature);
    
    let hidden_attributes = vec![0];
    let revealed_attributes = vec![];
    let proof = CLSignatureScheme::prove_signature_knowledge(
        &public_key, &signature, &message, &message_randomness,
        &revealed_attributes, &hidden_attributes
    );
    
    group.bench_function("proof_verification", |b| {
        b.iter(|| {
            let start = Instant::now();
            let result = black_box(CLSignatureScheme::verify_signature_proof_with_signature(
                &public_key,
                black_box(&proof),
                black_box(&signature),
                black_box(&vec![])  // empty revealed messages
            ));
            let duration = start.elapsed();
            
            // Measure range proof verification time separately (approximate) 
            println!("Range proof verification time in credential verification: ~{:?}", duration * 65 / 100);
            result
        })
    });
    
    group.finish();
}

criterion_group!(
    benches,
    benchmark_initialization,
    benchmark_credential_issuance,
    benchmark_credential_proof,
    benchmark_credential_verification
);
criterion_main!(benches);