/**
 * @file homomorphic_ops.hpp
 * @brief Homomorphic operations for encrypted similarity computation
 * 
 * This module implements the core homomorphic operations needed for
 * encrypted similarity search, including:
 * - Homomorphic inner product (HomoIP)
 * - Homomorphic distance computation
 * - Homomorphic addition and multiplication
 */

#ifndef PRAG_SERVER_HOMOMORPHIC_OPS_HPP
#define PRAG_SERVER_HOMOMORPHIC_OPS_HPP

#include <memory>
#include <vector>
#include <seal/seal.h>
#include "common/config.hpp"
#include "common/types.hpp"

namespace prag {

/**
 * @class HomomorphicOps
 * @brief Homomorphic operations for encrypted vector operations
 * 
 * This class provides homomorphic operations on CKKS ciphertexts
 * for computing similarity scores and distances in the encrypted domain.
 * 
 * Key operations:
 * - HomoIP: Homomorphic inner product <enc_a, enc_b>
 * - HomoDist: Homomorphic squared distance ||enc_a - enc_b||^2
 * - HomoAdd: Homomorphic addition
 * - HomoMul: Homomorphic multiplication
 */
class HomomorphicOps {
public:
    /**
     * @brief Constructor
     * @param context SEAL context
     * @param public_key Public key
     * @param relin_keys Relinearization keys
     * @param galois_keys Galois keys for rotation
     */
    HomomorphicOps(std::shared_ptr<seal::SEALContext> context,
                   const seal::PublicKey& public_key,
                   const seal::RelinKeys& relin_keys,
                   const seal::GaloisKeys& galois_keys);
    
    // =========================================================================
    // Core Homomorphic Operations
    // =========================================================================
    
    /**
     * @brief Homomorphic inner product: <enc_a, enc_b>
     * 
     * Computes the inner product of two encrypted vectors.
     * Uses CKKS slot packing and rotation for efficient computation.
     * 
     * @param enc_a First encrypted vector
     * @param enc_b Second encrypted vector
     * @param dimension Vector dimension
     * @return Encrypted inner product (single value in first slot)
     */
    seal::Ciphertext homoInnerProduct(
        const seal::Ciphertext& enc_a,
        const seal::Ciphertext& enc_b,
        size_t dimension);
    
    /**
     * @brief Homomorphic squared distance: ||enc_a - enc_b||^2
     * 
     * Computes the squared Euclidean distance between two encrypted vectors.
     * Distance = ||a||^2 + ||b||^2 - 2<a,b>
     * 
     * @param enc_a First encrypted vector
     * @param enc_b Second encrypted vector
     * @param dimension Vector dimension
     * @return Encrypted squared distance
     */
    seal::Ciphertext homoDistance(
        const seal::Ciphertext& enc_a,
        const seal::Ciphertext& enc_b,
        size_t dimension);
    
    /**
     * @brief Homomorphic cosine similarity
     * 
     * Approximates cosine similarity between two encrypted vectors.
     * Note: Requires vectors to be pre-normalized for accurate results.
     * 
     * @param enc_a First encrypted vector (should be normalized)
     * @param enc_b Second encrypted vector (should be normalized)
     * @param dimension Vector dimension
     * @return Encrypted cosine similarity
     */
    seal::Ciphertext homoCosineSimilarity(
        const seal::Ciphertext& enc_a,
        const seal::Ciphertext& enc_b,
        size_t dimension);
    
    // =========================================================================
    // Basic Operations
    // =========================================================================
    
    /**
     * @brief Homomorphic addition: enc_a + enc_b
     */
    seal::Ciphertext add(const seal::Ciphertext& enc_a,
                         const seal::Ciphertext& enc_b);
    
    /**
     * @brief Homomorphic subtraction: enc_a - enc_b
     */
    seal::Ciphertext subtract(const seal::Ciphertext& enc_a,
                              const seal::Ciphertext& enc_b);
    
    /**
     * @brief Homomorphic multiplication: enc_a * enc_b
     */
    seal::Ciphertext multiply(const seal::Ciphertext& enc_a,
                              const seal::Ciphertext& enc_b);
    
    /**
     * @brief Homomorphic scalar multiplication: scalar * enc_a
     */
    seal::Ciphertext scalarMultiply(const seal::Ciphertext& enc_a,
                                    double scalar);
    
    /**
     * @brief Homomorphic negation: -enc_a
     */
    seal::Ciphertext negate(const seal::Ciphertext& enc_a);
    
    /**
     * @brief Homomorphic square: enc_a^2
     */
    seal::Ciphertext square(const seal::Ciphertext& enc_a);

    /**
     * @brief Get an estimate of maximum multiplicative depth supported by the
     * current SEAL context (number of coeff_modulus primes - 1).
     * @return Maximum multiplicative depth
     */
    size_t maxMultiplicativeDepth() const;
    
    // =========================================================================
    // Batch Operations
    // =========================================================================
    
    /**
     * @brief Compute inner products with multiple vectors
     * @param enc_query Encrypted query vector
     * @param enc_vectors Encrypted database vectors
     * @param dimension Vector dimension
     * @return Vector of encrypted inner products
     */
    std::vector<seal::Ciphertext> batchInnerProduct(
        const seal::Ciphertext& enc_query,
        const std::vector<seal::Ciphertext>& enc_vectors,
        size_t dimension);
    
    /**
     * @brief Compute distances to multiple vectors
     * @param enc_query Encrypted query vector
     * @param enc_vectors Encrypted database vectors
     * @param dimension Vector dimension
     * @return Vector of encrypted distances
     */
    std::vector<seal::Ciphertext> batchDistance(
        const seal::Ciphertext& enc_query,
        const std::vector<seal::Ciphertext>& enc_vectors,
        size_t dimension);
    
    // =========================================================================
    // Utility Operations
    // =========================================================================
    
    /**
     * @brief Rotate ciphertext by k positions
     * @param ct Ciphertext
     * @param k Rotation amount
     * @return Rotated ciphertext
     */
    seal::Ciphertext rotate(const seal::Ciphertext& ct, int k);
    
    /**
     * @brief Sum all slots into first slot
     * @param ct Ciphertext with values in multiple slots
     * @param n Number of slots to sum
     * @return Ciphertext with sum in first slot
     */
    seal::Ciphertext sumSlots(const seal::Ciphertext& ct, size_t n);
    
    /**
     * @brief Get SEAL evaluator
     * @return Evaluator reference
     */
    seal::Evaluator& getEvaluator() { return evaluator_; }
    
    /**
     * @brief Get CKKS encoder
     * @return Encoder reference
     */
    seal::CKKSEncoder& getEncoder() { return encoder_; }

private:
    std::shared_ptr<seal::SEALContext> context_;
    seal::PublicKey public_key_;
    seal::RelinKeys relin_keys_;
    seal::GaloisKeys galois_keys_;
    seal::Evaluator evaluator_;
    seal::CKKSEncoder encoder_;
    seal::Encryptor encryptor_;
    
    size_t slot_count_;
};

}  // namespace prag

#endif  // PRAG_SERVER_HOMOMORPHIC_OPS_HPP