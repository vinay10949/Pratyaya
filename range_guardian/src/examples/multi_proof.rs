//! Example demonstrating the combination of independent multiple proofs.
//!
//! This example shows how to use `create_multi_proof` for validating multiple
//! attributes of a single party (e.g., salary >= $80k, age >= 21, credit score >= 700)
//! in a single unified proof.
//!
//! It also demonstrates `create_batch_proof` for batch processing multiple parties
//! in one indivisible transaction.

use range_guardian::{
    create_batch_proof, create_multi_proof, verify_batch_proof, verify_multi_proof, RangeGens,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("Range Guardian - Multi-Proof Example");

    // Example 1: Multi-attribute proof for one person
    println!("\n1. Creating multi-attribute proof for one person:");
    println!("   - Salary: $85,000 (must be >= $80,000)");
    println!("   - Age: 25 (must be >= 21)");

    // Attributes: (value, min, max)
    let attributes = vec![
        (85000, 80000, 100000), // Salary: 85000 in [80000, 100000]
        (25, 21, 100),          // Age: 25 in [21, 100]
    ];

    // Calculate required generators
    let max_range = attributes
        .iter()
        .map(|(_, min, max)| max - min)
        .max()
        .unwrap();
    let nbits = range_guardian::choose_nbits_for_range(max_range);
    let num_proofs = attributes.len() * 2;
    let gens = RangeGens::new(nbits, num_proofs);

    // Create the proof
    let proof_data = create_multi_proof(&gens, attributes.clone(), b"multi_attr_proof")?;
    println!("   Proof created successfully.");

    // Verify the proof
    let ranges: Vec<(usize, usize)> = attributes
        .into_iter()
        .map(|(_, min, max)| (min, max))
        .collect();
    let result = verify_multi_proof(&gens, &proof_data, ranges, b"multi_attr_proof");
    match result {
        Ok(_) => println!("   Verification successful!"),
        Err(e) => println!("   Verification failed: {:?}", e),
    }

    // Example 2: Batch proof for multiple parties
    println!("\n2. Creating batch proof for multiple parties:");
    println!("   Party 1: Salary $85,000 (>= $80,000)");
    println!("   Party 2: Age 30 (>= 21)");

    let parties = vec![
        vec![(85000, 80000, 100000)], // Party 1: Salary
        vec![(30, 21, 100)],          // Party 2: Age
    ];

    // Flatten to calculate max_range and num_proofs
    let all_attributes: Vec<_> = parties.iter().flatten().cloned().collect();
    let max_range = all_attributes
        .iter()
        .map(|(_, min, max)| max - min)
        .max()
        .unwrap();
    let nbits = range_guardian::choose_nbits_for_range(max_range);
    let num_proofs = all_attributes.len() * 2;
    let gens = RangeGens::new(nbits, num_proofs);

    // Create batch proof
    let batch_proof = create_batch_proof(&gens, parties.clone(), b"batch_proof")?;
    println!("   Batch proof created successfully.");

    // Verify batch proof
    let parties_ranges: Vec<Vec<(usize, usize)>> = parties
        .into_iter()
        .map(|party| party.into_iter().map(|(_, min, max)| (min, max)).collect())
        .collect();
    let result = verify_batch_proof(&gens, &batch_proof, parties_ranges, b"batch_proof");
    match result {
        Ok(_) => println!("   Batch verification successful!"),
        Err(e) => println!("   Batch verification failed: {:?}", e),
    }

    println!("\nAll examples completed.");
    Ok(())
}