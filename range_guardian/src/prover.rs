use super::{Error, ProofData, RangeGens};
use bulletproofs::RangeProof;
use curve25519_dalek::Scalar;

use merlin::Transcript;
use rand_core::OsRng;


/// Create a Bulletproof proving that `value ∈ [min, max]`.
///
/// This is done by proving **two range proofs** simultaneously:
/// - v1 = value - min >= 0
/// - v2 = max - value >= 0
///
/// Aggregating both ensures `value` lies inside the interval.
pub fn create_proof(
    gens:&RangeGens,
    value: usize,
    min: usize,
    max: usize,
    transcript_label: &'static [u8],
) -> Result<ProofData, Error> {
    create_multi_proof(gens, vec![(value, min, max)], transcript_label)
}

/// Create a Bulletproof proving multiple attributes for a single party.
pub fn create_multi_proof(
    gens: &RangeGens,
    attributes: Vec<(usize, usize, usize)>,
    transcript_label: &'static [u8],
) -> Result<ProofData, Error> {
    if attributes.is_empty() {
        return Err(Error::Custom("no attributes".to_string()));
    }
    let mut all_values = Vec::new();
    let mut max_range = 0;
    for (value, min, max) in &attributes {
        if *min >= *max {
            return Err(Error::InvalidRange { min: *min, max: *max });
        }
        let v1 = value.wrapping_sub(*min);
        let v2 = max.wrapping_sub(*value);
        let range = max - min;
        if range > max_range {
            max_range = range;
        }
        all_values.push(v1 as u64);
        all_values.push(v2 as u64);
    }
    let nbits = crate::choose_nbits_for_range(max_range);
    if nbits > gens.nbits || all_values.len() > gens.bullet_gens.gens_capacity {
        return Err(Error::ProofError(bulletproofs::ProofError::InvalidGeneratorsLength));
    }
    let mut rng = OsRng;
    let blindings = (0..all_values.len()).map(|_| Scalar::random(&mut rng)).collect::<Vec<_>>();
    let mut prover_transcript = Transcript::new(transcript_label);
    let (proof, commitments) = RangeProof::prove_multiple(
        &gens.bullet_gens,
        &gens.ped_gens,
        &mut prover_transcript,
        &all_values,
        &blindings,
        nbits,
    )?;
    Ok(ProofData::new(proof, commitments, transcript_label))
}

/// Create a Bulletproof proving multiple attributes for multiple parties.
pub fn create_batch_proof(
    gens: &RangeGens,
    parties: Vec<Vec<(usize, usize, usize)>>,
    transcript_label: &'static [u8],
) -> Result<ProofData, Error> {
    let attributes = parties.into_iter().flatten().collect();
    create_multi_proof(gens, attributes, transcript_label)
}

/// Create a Bulletproof with arithmetic operations on derived values.
pub fn create_arithmetic_multi_proof(
    gens: &RangeGens,
    attributes: Vec<(usize, usize, usize)>,
    derived: Vec<(usize, usize, usize)>,
    transcript_label: &'static [u8],
) -> Result<ProofData, Error> {
    if attributes.is_empty() && derived.is_empty() {
        return Err(Error::Custom("no attributes or derived".to_string()));
    }
    let mut all_values = Vec::new();
    let mut ranges = Vec::new();
    for (value, min, max) in &attributes {
        if *min >= *max {
            return Err(Error::InvalidRange { min: *min, max: *max });
        }
        let v1 = value.wrapping_sub(*min);
        let v2 = max.wrapping_sub(*value);
        all_values.push(v1 as u64);
        all_values.push(v2 as u64);
        ranges.push((*min, *max));
    }
    for (value, min, max) in &derived {
        if *min >= *max {
            return Err(Error::InvalidRange { min: *min, max: *max });
        }
        all_values.push(*value as u64);
        ranges.push((*min, *max));
    }
    let mut max_range = 0;
    for (min, max) in &ranges {
        let range = max - min;
        if range > max_range {
            max_range = range;
        }
    }
    let nbits = crate::choose_nbits_for_range(max_range);
    if nbits > gens.nbits || all_values.len() > gens.bullet_gens.gens_capacity {
        return Err(Error::ProofError(bulletproofs::ProofError::InvalidGeneratorsLength));
    }
    let mut rng = OsRng;
    let blindings = (0..all_values.len()).map(|_| Scalar::random(&mut rng)).collect::<Vec<_>>();
    let mut prover_transcript = Transcript::new(transcript_label);
    let (proof, commitments) = RangeProof::prove_multiple(
        &gens.bullet_gens,
        &gens.ped_gens,
        &mut prover_transcript,
        &all_values,
        &blindings,
        nbits,
    )?;
    Ok(ProofData::new(proof, commitments, transcript_label))
}
