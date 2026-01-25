//! A library for creating and verifying bk range proofs.
//!
//! This library provides a simple API to prove that a `u64` value
//! lies within a specified `[min, max]` range, without revealing the value.

pub mod error;
pub mod prover;
pub mod verifier;

pub use error::Error;
pub use prover::create_proof;
pub use prover::create_multi_proof;
pub use prover::create_batch_proof;
pub use prover::create_arithmetic_multi_proof;
pub use verifier::verify_proof;
pub use verifier::verify_multi_proof;
pub use verifier::verify_batch_proof;
pub use verifier::verify_arithmetic_multi_proof;


pub use bulletproofs::{BulletproofGens, PedersenGens, RangeProof};
pub use curve25519_dalek::ristretto::CompressedRistretto;

/// Computes the number of bits needed for a range proof.
pub fn choose_nbits_for_range(upper_bound: usize) -> usize {
    let min_bits = if upper_bound == 0 {
        1usize
    } else {
        64 - upper_bound.leading_zeros() as usize
    };
    match min_bits {
        0..=8 => 8,
        9..=16 => 16,
        17..=32 => 32,
        _ => 64,
    }
}

/// A struct to hold the expensive-to-generate cryptographic parameters.
///
/// These generators should be created once and reused for all proofs
/// and verifications.
#[derive(Clone)]
pub struct RangeGens {
    pub bullet_gens: BulletproofGens,
    pub ped_gens: PedersenGens,
    pub nbits:usize
}

impl RangeGens {
    /// Create new generators.
    ///
    /// # Arguments
    /// * `max_nbits`: The maximum bit-length for the ranges.
    /// * `max_proofs`: The maximum number of range proofs.
    pub fn new(max_nbits: usize, max_proofs: usize) -> Self {
        RangeGens {
            bullet_gens: BulletproofGens::new(max_nbits, max_proofs),
            ped_gens: PedersenGens::default(),
            nbits: max_nbits
        }
    }


}


/// A container for the proof and its associated commitment.
///
/// This struct holds the serialized proof data and can be
/// easily serialized/deserialized (e.g., as JSON) if the
/// `serde` feature is enabled.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofData {
    /// The serialized Bulletproofs `RangeProof`.
    pub proof_bytes: Vec<u8>,
    /// The serialized `CompressedRistretto` commitment.
    pub commitment_bytes: Vec<Vec<u8>>,

    pub label:&'static [u8]
}

impl ProofData {
    /// Creates a new `ProofData` bundle from a proof and commitment.
    pub fn new(proof: RangeProof, commitment: Vec<CompressedRistretto>,label:&'static [u8]) -> Self {
        Self {
            proof_bytes: proof.to_bytes(),
            commitment_bytes: vec![commitment[0].as_bytes().to_vec(),commitment[1].as_bytes().to_vec()],
            label
        }
    }

    /// Deserializes the bytes back into a proof and commitment tuple.
    pub fn to_proof_tuple(&self) -> Result<(RangeProof, Vec<CompressedRistretto>), Error> {
        let proof = RangeProof::from_bytes(&self.proof_bytes)
            .map_err(|e| Error::SerializationError(e.to_string()))?;

        let mut commitments=vec![];
        for commitment_bytes in self.commitment_bytes.iter(){
            let commitment = CompressedRistretto::from_slice(commitment_bytes)
            .map_err(|_| Error::SerializationError("Invalid commitment bytes".to_string()))?;
            commitments.push(commitment);
        }
   
        Ok((proof, commitments))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROOF_TRANSCRIPT_LABEL: &'static [u8] = b"income_proof_2025";

    #[test]
    fn test_valid_proof_lifecycle() {
        let (min, max, val) = (50000, 100000, 99999);

        // 1. Setting up the generator
        let range = max - min;
        let nbits = crate::choose_nbits_for_range(range);
        let gens = RangeGens::new(nbits, 2);
        // 2. Prover
        let proof_data = create_proof(&gens, val, min, max,PROOF_TRANSCRIPT_LABEL).unwrap();

        // 3. Verifier
        let result = verify_proof(&gens, &proof_data, min, max,PROOF_TRANSCRIPT_LABEL);
        assert!(result.is_ok());
    }

    #[test]
    fn test_invalid_value_too_low() {
        let (min, max, val) = (50000, 100000, 4999);
        let range = max - min;
        let nbits = crate::choose_nbits_for_range(range);
        let gens = RangeGens::new(nbits, 2);
        // create_proof should fail fast
        let result = create_proof(&gens, val, min, max,PROOF_TRANSCRIPT_LABEL);
        let result = verify_proof(&gens, &result.unwrap(), min, max,PROOF_TRANSCRIPT_LABEL);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_value_too_high() {
        let (min, max, val) = (50000, 100000, 100005);
        let range = max - min;
        let nbits = crate::choose_nbits_for_range(range);
        let gens = RangeGens::new(nbits, 2);

        let result = create_proof(&gens, val, min, max,PROOF_TRANSCRIPT_LABEL);
        let result = verify_proof(&gens, &result.unwrap(), min, max,PROOF_TRANSCRIPT_LABEL);
         assert!(result.is_err());
        println!("Result :{:?}",result);
    }

    #[test]
    fn test_verification_fails_with_wrong_range() {
       let (min, max, val) = (50000, 100000, 75000);
        let range = max - min;
        let nbits = crate::choose_nbits_for_range(range);
        let gens = RangeGens::new(nbits, 2);

        // Create a valid proof
        let proof_data = create_proof(&gens, val, min, max,PROOF_TRANSCRIPT_LABEL).unwrap();

        // Try to verify with a different range
        let (wrong_min, wrong_max) = (0, 100000);

        // This fails because the `nbits` calculation is different,
        // which alters the transcript used for verification.
        let result = verify_proof(&gens, &proof_data, wrong_min, wrong_max,PROOF_TRANSCRIPT_LABEL);
        println!("Result {:?}",result);
        assert!(matches!(result, Err(Error::ProofError(_))));
    }

    #[test]
    fn test_verify_known_buggy_proof() {
        // This Invalid proof.
        let p_hex = "f8abbe02585e0955d8af07b380c3990f9c66c56fa448a991086b502ebfe95e3d2cfcad029e095218c35f6b3d563e776685cf9aebe22b8381ce021a48b65492049e271dbc3dfe90d94bb724af2f88287943ca010205732b1b60cb4e317741144290a824a4c933ce0dfcfc2a9b1c3c3e5e2560b1af656eb97a3dc0d8cbd2233a4a3df545f96c2ea198521f4a2f5dd3fab7810af7eb67cf219f0274f976c3a41d0acfe4734f849585b574941a18e6d3c21b9e91774bf1efcfcd76e83901d0e79f037b7f49f16d2e43ab380785f2ccbac8f9c8a6aa5b4fb124be16ebddc08e4dd607a2eac625c5fdd494a1e6976ec86a287cc715b3617cfd9e89c51d0bfea97a47310e880ce8717f624927df8b6acb2e7ae41704cd6e36ef69ff3909b49dca6be14272c244b29ba35b08d1d947f6d2b73ce3f3b8ea05d3a0b84df1f8ddc38552a85c72b1149df9ca398c5b9a6471dba2ceedf78656180b07d2e1b008d3fd3835642946dab4b4508b468ee113d66729fa19c00ed94216fe183c6cdc8d7f8aec5c8e625a941807d5cc67e99ffc2cdecfac27b9eaad1a0accf266165de6af1cb182727dbc3df24bfd9a1de604643f5667ba75b319e06c701bd4ce31b82e809c4cd711288c5c5849482b7b1aaa684462cfddb7797751f6bc459e71c6e0d0995ffc083a5c6efaf4226ec6b7daf456b7819465a2388b7058addf7a39a1b9f5b613c4aad604fd06602915c6c92df8090cd3b648771cf34f968bf086bfddb25f7b9c501d480d";
        let c_hex1 = "0800a97dd43ee41551d63d5d630e1852d3af06b4896a5a435b2d46a23ba36b0d";
        let c_hex2 = "0800a97dd43ee41551d63d5d630e1852d3af06b4896a5a435b2d46a23ba36b0d";

        let proof_bytes = hex::decode(p_hex).unwrap();
        let commitment1_bytes = hex::decode(c_hex1).unwrap();
        let commitment2_bytes = hex::decode(c_hex2).unwrap();
        let proof_data = ProofData {
            proof_bytes,
            commitment_bytes:vec![commitment1_bytes,commitment2_bytes],
            label:PROOF_TRANSCRIPT_LABEL
            
        };

        // The *actual* parameters from your code
        let min_salary: usize = 50000;
        let max_salary: usize = 100000;

        // Your code used `BulletproofGens::new(128, 1)`
        let gens = RangeGens::new(128, 1);

        // The verification should SUCCEED, as the logic bug
        // proved 0, which is valid for the calculated bit-range.
        let result = verify_proof(&gens, &proof_data, min_salary, max_salary,PROOF_TRANSCRIPT_LABEL);
        assert!(
            result.is_err(),
            "Verification of the invalid proof should not succeed"
        );
    }


    #[test]
    fn test_valid_proof() {
        let p_hex="d24bcf87d24563f26c0c5e851a5e7e487e15b9bfe6c473f6d6fa3335ef3ba528be351672551dc13ddbab5da0346dfd699dc4cb0e988a47d5e88c04c9c8c37f6c547246dc6e0b2f136b809c8f17592966dcb1713b76c9ff038a1c8c25bead7d54f45916aa617a881a605ec101e07f027ca291b0cb5ba55ee2a5b150311333c61f897070eda59e934c8130ae5efc81b25f346c82409354fcc731d7326f6770df0c91e36050db94276ea13cc28a3dcdd08a4b951c2b9396fb86b91321cb3c42630e29a659bf1e4200fd4b0cf8b5012089c93d51739ccca0d185d7b8c3c82ffaa9042cf697fe7e75e17e232dc1c8f0151fc27f70d10a1275f04e10da0983526de039d22a6a53056e8e8f36789228ae2a5a5fea3d208da3e4dccdbc5c0ea6191d5b3788af1c27bd6462b5bcc5f4bacf9a409f55cc773c4d5b32452545ff45dc95b05b48a679b88428aafcea4526d535fcf1430516069a8fcd26013a457b1e9047ee1ad4ff5f5bed4987f084c764d0a33b9c9abbc46fa8b814c7521b02c7527befca4d74e2b1e86f81a21440783c8d5d32aebee915b6a88f6a4a4cd8f32e543b6986522a2c37c5c96dc36439e1a62e7eb25169651f5a1fab4a0ad9ea31839bcacb8b6742994b6a4eba9b2fc2494ba76f6802b2a6b4d922ae16e68262e9f698a2c3ee68c8513e12e7217acaed3ad28e216f750aaf3dd679b391063596d97a8d2b7b2554a8773eee6ea80ca49f522f51975819dad04d545142c3c08bedd2a017c9cb840cf5a1bfb4a1f19ba62a795fa410439c3a941c1c7ca91a4a5aaef291d43492d40470ba3313c7c92a40d0cde5666344d08f40ec1d4c95ee428eea29c0295b047005";
        let c_hex1 = "68973b5869949067c11591ac8480b17238ab2f5e2b1b012b78b6212a27a7197a";
        let c_hex2 = "66f4d824308268c046892aa77fe20cc0c382eb56aea06425e1701dd3a98cfe11";

        let proof_bytes = hex::decode(p_hex).unwrap();
        let commitment1_bytes = hex::decode(c_hex1).unwrap();
        let commitment2_bytes = hex::decode(c_hex2).unwrap();
        let proof_data = ProofData {
            proof_bytes,
            commitment_bytes:vec![commitment1_bytes,commitment2_bytes],
            label:b"income_proof"

        };
        let range = 90000 - 50000;
        let nbits = crate::choose_nbits_for_range(range);
        let gens = RangeGens::new(nbits, 2);

        // 3. Verifier
        let result = verify_proof(&gens, &proof_data, 50000, 90000,&proof_data.label);
        println!("{result:?}");
        assert!(result.is_ok());
    }

    #[test]
    fn test_arithmetic_proof() {
        let derived = vec![(15000, 10000, 20000), (16000, 10000, 20000)]; // Two derived values in range
        let mut max_range = 0;
        for (_, min, max) in &derived {
            let r = max - min;
            if r > max_range { max_range = r; }
        }
        let nbits = crate::choose_nbits_for_range(max_range);
        let num_vars = derived.len();
        let gens = RangeGens::new(nbits, num_vars);
        let proof_data = create_arithmetic_multi_proof(&gens, vec![], derived.clone(), PROOF_TRANSCRIPT_LABEL).unwrap();
        let derived_ranges: Vec<_> = derived.into_iter().map(|(_, min, max)| (min, max)).collect();
        let result = verify_arithmetic_multi_proof(&gens, &proof_data, vec![], derived_ranges, PROOF_TRANSCRIPT_LABEL);
        assert!(result.is_ok());
    }


}
