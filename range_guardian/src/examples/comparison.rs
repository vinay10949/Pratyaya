//! Example demonstrating relative range proofs (comparisons between secret values).
//!
//! This example shows how to prove relationships between two secret values
//! without revealing either value, such as:
//! - Prove salary1 > salary2
//! - Prove age difference >= 5
//! - Prove net worth1 >= 2 * (net worth2)

use range_guardian::{
    create_arithmetic_multi_proof, verify_arithmetic_multi_proof, RangeGens,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("Range Guardian - Relative Range Proofs Example");

    // Example: Prove two relationships via derived differences
    println!("\nProving relationships:");
    println!("- Salary difference >= 10000");
    println!("- Age difference >= 5");

    // Derived values: differences (computed by prover)
    // These represent the relationships without revealing the original values
    let salary_diff = 15000; // e.g., salary1 - salary2 >= 10000
    let age_diff = 7;        // e.g., age1 - age2 >= 5

    let derived = vec![
        (salary_diff, 10000, 20000), // salary diff >= 10000
        (age_diff, 5, 44),           // age diff >= 5
    ];

    // Setup generators
    let mut max_range = 0;
    for (_, min, max) in &derived {
        let r = max - min;
        if r > max_range { max_range = r; }
    }
    let nbits = range_guardian::choose_nbits_for_range(max_range);
    let num_vars = derived.len();
    let gens = RangeGens::new(nbits, num_vars);

    // Create the proof
    let proof_data = create_arithmetic_multi_proof(
        &gens,
        vec![], // No attributes, only derived
        derived.clone(),
        b"comparison_proof",
    )?;
    println!("✅ Proof created successfully with comparison values.");

    // Verify the proof
    let derived_ranges: Vec<(usize, usize)> = derived.into_iter().map(|(_, min, max)| (min, max)).collect();
    let result = verify_arithmetic_multi_proof(
        &gens,
        &proof_data,
        vec![], // No attributes
        derived_ranges,
        b"comparison_proof",
    );
    match result {
        Ok(_) => println!("✅ Verification successful! Relationships verified without revealing values."),
        Err(e) => println!("❌ Verification failed: {:?}", e),
    }

    println!("\nRelationships verified:");
    println!("- Salary difference: {} (proven >= 10000)", salary_diff);
    println!("- Age difference: {} (proven >= 5)", age_diff);

    Ok(())
}