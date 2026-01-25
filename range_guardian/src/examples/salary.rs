use std::env;
use range_guardian::{create_proof, verify_proof, RangeGens};

fn main() {
    /// Transcript label used for domain separation
    const PROOF_TRANSCRIPT_LABEL: &'static [u8] = b"income_salary_proof";

    // --- 1. Parse command-line arguments ---
    //
    // Usage example:
    // cargo run -- 50000 100000 75000
    //
    // Defaults to (min=50_000, max=100_000, salary=75_000)
    let args: Vec<String> = env::args().collect();

    let min_salary = args.get(1)
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(50_000);

    let max_salary = args.get(2)
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(100_000);

    let salary = args.get(3)
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(75_000);

    println!("\n--- Configuration ---");
    println!("Min Salary   : {}", min_salary);
    println!("Max Salary   : {}", max_salary);
    println!("Secret Salary: {}", salary);
    println!("---------------------");

    // --- 2. Setup public parameters ---
    //
    // These are public cryptographic generators that can be reused.
    let range = max_salary - min_salary;
    let nbits = range_guardian::choose_nbits_for_range(range);
    let gens = RangeGens::new(nbits, 2);

    // --- 3. Prover: Create the proof ---
    println!("\n--- Prover ---");
    let proof_data = match create_proof(&gens, salary, min_salary, max_salary, PROOF_TRANSCRIPT_LABEL) {
        Ok(data) => {
            println!("✅ Proof created successfully!");
            for commitment in data.commitment_bytes.iter(){
                println!("Commitment (hex): {}", hex::encode(&commitment));
            }
            println!(
                "Proof (hex, truncated): {}...",
                hex::encode(&data.proof_bytes[..32])
            );
            data
        }
        Err(e) => {
            println!("❌ Unexpected proof creation error: {}", e);
            return;
        }
    };

    // --- 4. Verifier: Verify the proof ---
    println!("\n--- Verifier ---");
    match verify_proof(&gens, &proof_data, min_salary, max_salary, PROOF_TRANSCRIPT_LABEL) {
        Ok(()) => {
            println!(
                "✅✅✅ Verification SUCCESS: salary is in range [{}, {}]",
                min_salary, max_salary
            );
        }
        Err(e) => {
            println!("❌ Verification FAILED: {}", e);
            return;
        }
    }

    // --- 5. DEMO: Show verification failure with wrong public range ---
    println!("\n--- DEMO: Verifying with wrong range ---");
    let wrong_min = 0;
    let wrong_max = max_salary;
    println!("Verifying proof against incorrect range [{}, {}]...", wrong_min, wrong_max);

    match verify_proof(&gens, &proof_data, wrong_min, wrong_max, PROOF_TRANSCRIPT_LABEL) {
        Ok(()) => println!("⚠️  ERROR: Verification unexpectedly succeeded!"),
        Err(e) => println!("✅ Verification correctly failed: {}", e),
    }
}
