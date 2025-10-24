use super::{Error, ProofData, RangeGens};
use merlin::Transcript;

/// The transcript label used for the proof (must match the prover).

/// Verifies a range proof.
///
/// # Arguments
/// * `gens` - The pre-computed cryptographic generators.
/// * `proof_data` - The `ProofData` received from the prover.
/// * `min` - The (public) minimum of the range.
/// * `max` - The (public) maximum of the range.
/// * `proof_transcription_label` - The transcript label used for the proof (must match the prover).
///
/// # Returns
/// `Ok(())` if the proof is valid, or an `Error` if verification fails.
pub fn verify_proof(
    gens: &RangeGens,
    proof_data: &ProofData,
    min: usize,
    max: usize,
    proof_transcription_label: &'static [u8],
) -> Result<(), Error> {
    // --- 1. Input Validation ---
    if min > max {
        return Err(Error::InvalidRange { min, max });
    }

    // --- 2. Setup Parameters ---
    // The verifier must re-calculate the exact same parameters as the prover.
    let range = max - min;
    let nbits = RangeGens::choose_nbits_for_range(range);

    if nbits > gens.bullet_gens.gens_capacity {
        return Err(Error::ProofError(
            bulletproofs::ProofError::InvalidGeneratorsLength,
        ));
    }

    // --- 3. Deserialize Proof ---
    let (proof, commitments) = proof_data.to_proof_tuple()?;

    // --- 4. Verify Proof ---
    let mut verifier_ts = Transcript::new(proof_transcription_label);

    proof.verify_multiple(
        &gens.bullet_gens,
        &gens.ped_gens,
        &mut verifier_ts,
        &commitments,
        nbits,
    )?;

    // If verify_single returns Ok, the proof is valid.
    Ok(())
}
