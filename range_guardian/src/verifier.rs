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
    verify_multi_proof(gens, proof_data, vec![(min, max)], proof_transcription_label)
}

/// Verifies a multi-attribute range proof.
pub fn verify_multi_proof(
    gens: &RangeGens,
    proof_data: &ProofData,
    ranges: Vec<(usize, usize)>,
    proof_transcription_label: &'static [u8],
) -> Result<(), Error> {
    if ranges.is_empty() {
        return Err(Error::Custom("no ranges".to_string()));
    }
    let mut max_range = 0;
    for (min, max) in &ranges {
        if min > max {
            return Err(Error::InvalidRange { min: *min, max: *max });
        }
        let range = max - min;
        if range > max_range {
            max_range = range;
        }
    }
    let nbits = crate::choose_nbits_for_range(max_range);
    if nbits > gens.nbits || ranges.len() * 2 > gens.bullet_gens.gens_capacity {
        return Err(Error::ProofError(bulletproofs::ProofError::InvalidGeneratorsLength));
    }
    let (proof, commitments) = proof_data.to_proof_tuple()?;
    let mut verifier_ts = Transcript::new(proof_transcription_label);
    proof.verify_multiple(
        &gens.bullet_gens,
        &gens.ped_gens,
        &mut verifier_ts,
        &commitments,
        nbits,
    )?;
    Ok(())
}

/// Verifies a batch range proof for multiple parties.
pub fn verify_batch_proof(
    gens: &RangeGens,
    proof_data: &ProofData,
    parties_ranges: Vec<Vec<(usize, usize)>>,
    proof_transcription_label: &'static [u8],
) -> Result<(), Error> {
    let ranges = parties_ranges.into_iter().flatten().collect();
    verify_multi_proof(gens, proof_data, ranges, proof_transcription_label)
}

/// Verifies a proof with arithmetic operations.
pub fn verify_arithmetic_multi_proof(
    gens: &RangeGens,
    proof_data: &ProofData,
    attributes_ranges: Vec<(usize, usize)>,
    derived_ranges: Vec<(usize, usize)>,
    transcript_label: &'static [u8],
) -> Result<(), Error> {
    if attributes_ranges.is_empty() && derived_ranges.is_empty() {
        return Err(Error::Custom("no ranges".to_string()));
    }
    let mut all_ranges = attributes_ranges;
    all_ranges.extend(derived_ranges);
    let mut max_range = 0;
    for (min, max) in &all_ranges {
        if min > max {
            return Err(Error::InvalidRange { min: *min, max: *max });
        }
        let range = max - min;
        if range > max_range {
            max_range = range;
        }
    }
    let nbits = crate::choose_nbits_for_range(max_range);
    let num_values = all_ranges.len();
    if nbits > gens.nbits || num_values > gens.bullet_gens.gens_capacity {
        return Err(Error::ProofError(bulletproofs::ProofError::InvalidGeneratorsLength));
    }
    let (proof, commitments) = proof_data.to_proof_tuple()?;
    let mut verifier_ts = Transcript::new(transcript_label);
    proof.verify_multiple(
        &gens.bullet_gens,
        &gens.ped_gens,
        &mut verifier_ts,
        &commitments,
        nbits,
    )?;
    Ok(())
}
