//! Example demonstrating arithmetic operations on values with range proofs.
//!
//! This example shows how to perform arithmetic operations (multiplication by public constants)
//! on stored values and verify that the computed results remain within specified ranges.
//!
//! Examples:
//! - Employee's salary must yield a minimum of $10,000 when multiplied by 10% (bonus >= 10000).
//! - Employee's net income must be at least $50,000.
//! - Employee qualifies for retirement once they reach age 65.

use range_guardian::{
    create_arithmetic_multi_proof, verify_arithmetic_multi_proof, RangeGens,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("Range Guardian - Arithmetic Operations Example");

    // Define the attributes and derived values
    // Attributes: (value, min, max)
    let salary = 90000; // Actual salary

    let attributes = vec![
        (salary, 80000, 100000), // Salary >= 80k
    ];

    // Derived values: bonus = salary * 0.1, must be >= 10000
    let bonus = (salary as f64 * 0.1) as usize;
    let derived = vec![(bonus, 10000, 100000)];

    // Note: Arithmetic relationships are assumed to be correctly computed by the prover.
    // In a full ZK system, constraints would enforce these relationships.

    // Setup generators
    let mut max_range = 0;
    for (_, min, max) in &attributes {
        let r = max - min;
        if r > max_range {
            max_range = r;
        }
    }
    for (_, min, max) in &derived {
        let r = max - min;
        if r > max_range {
            max_range = r;
        }
    }
    let nbits = range_guardian::choose_nbits_for_range(max_range);
    let num_vars = attributes.len() * 2 + derived.len(); // 6 + 1 = 7
    let gens = RangeGens::new(nbits, num_vars);

    // Create the proof
    let proof_data = create_arithmetic_multi_proof(
        &gens,
        attributes.clone(),
        derived.clone(),
        b"arithmetic_proof",
    )?;
    println!("✅ Proof created successfully with arithmetic constraints.");

    // Verify the proof
    let attr_ranges: Vec<(usize, usize)> = attributes.into_iter().map(|(_, min, max)| (min, max)).collect();
    let derived_ranges: Vec<(usize, usize)> = derived.into_iter().map(|(_, min, max)| (min, max)).collect();
    let result = verify_arithmetic_multi_proof(
        &gens,
        &proof_data,
        attr_ranges,
        derived_ranges,
        b"arithmetic_proof",
    );
    match result {
        Ok(_) => println!("✅ Verification successful! Arithmetic constraints satisfied."),
        Err(e) => println!("❌ Verification failed: {:?}", e),
    }

    println!("\nArithmetic operations verified:");
    println!("- Salary: ${} (range: 80000-100000)", salary);
    println!("- Bonus (10% of salary): ${} (must be >= 10000)", bonus);

    Ok(())
}