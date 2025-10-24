use super::{Error, ProofData, RangeGens};
use bulletproofs::{BulletproofGens, RangeProof};
use curve25519_dalek::scalar::Scalar;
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
    if min >= max {
        return Err(Error::InvalidRange {
            min,
            max
        });
    }

    let v1 = value.wrapping_sub(min); // should be >= 0
    let v2 = max.wrapping_sub(value); // should be >= 0
    let range = max.wrapping_sub(min); // upper bound for either v1 or v2

    let nbits = RangeGens::choose_nbits_for_range(range);
    let bp_gens = BulletproofGens::new(nbits, 2);

    let mut rng = OsRng;
    let blindings = vec![Scalar::random(&mut rng), Scalar::random(&mut rng)];

    let mut prover_transcript = Transcript::new(transcript_label);
    let (proof, commitments) = RangeProof::prove_multiple(
        &bp_gens,
        &gens.ped_gens,
        &mut prover_transcript,
        &vec![v1 as u64, v2 as u64],
        &blindings,
        nbits,
    )?;

    // We aggregate the commitments into one (or return both)
    if commitments.is_empty() {
        return Err(Error::Custom("no commitments produced".to_string()));
    }

    Ok(ProofData::new(proof, commitments,transcript_label))
}
