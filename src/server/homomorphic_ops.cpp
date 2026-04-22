/**
 * @file homomorphic_ops.cpp
 * @brief Implementation of homomorphic operations
 */

#include "server/homomorphic_ops.hpp"
#include <cmath>
#include <iostream>

namespace prag {

HomomorphicOps::HomomorphicOps(std::shared_ptr<seal::SEALContext> context,
                               const seal::PublicKey& public_key,
                               const seal::RelinKeys& relin_keys,
                               const seal::GaloisKeys& galois_keys)
    : context_(context),
      public_key_(public_key),
      relin_keys_(relin_keys),
      galois_keys_(galois_keys),
            evaluator_(*context),
            encoder_(*context),
            encryptor_(*context, public_key) {
    
    slot_count_ = encoder_.slot_count();
}

size_t HomomorphicOps::maxMultiplicativeDepth() const {
        if (!context_) return 0;
        auto first = context_->first_context_data();
        if (!first) return 0;
        const auto &coeff = first->parms().coeff_modulus();
        if (coeff.empty()) return 0;
        // Conservative estimate: multiplicative depth ≈ number of primes - 1
        return coeff.size() > 0 ? (coeff.size() - 1) : 0;
}

// =============================================================================
// Core Homomorphic Operations
// =============================================================================

seal::Ciphertext HomomorphicOps::homoInnerProduct(
    const seal::Ciphertext& enc_a,
    const seal::Ciphertext& enc_b,
    size_t dimension) {
    /**
     * Compute inner product <a, b> using homomorphic operations.
     * 
     * Algorithm:
     * 1. Compute element-wise product: c = a * b
     * 2. Sum all elements using rotation and addition
     * 
     * For packed encoding, we use the rotation-based sum algorithm.
     */
    
    // Element-wise multiplication
    seal::Ciphertext product;
    evaluator_.multiply(enc_a, enc_b, product);
    evaluator_.relinearize_inplace(product, relin_keys_);
    
    // Sum all slots into first slot
    seal::Ciphertext result = sumSlots(product, dimension);
    
    return result;
}

seal::Ciphertext HomomorphicOps::homoDistance(
    const seal::Ciphertext& enc_a,
    const seal::Ciphertext& enc_b,
    size_t dimension) {
    /**
     * Compute squared Euclidean distance ||a - b||^2.
     * 
     * Formula: ||a - b||^2 = ||a||^2 + ||b||^2 - 2<a, b>
     * 
     * For efficiency, we compute: ||a - b||^2 = sum((a_i - b_i)^2)
     */
    
    // Compute a - b
    seal::Ciphertext diff = subtract(enc_a, enc_b);
    
    // Compute (a - b)^2
    seal::Ciphertext squared = square(diff);
    
    // Sum all slots
    seal::Ciphertext result = sumSlots(squared, dimension);
    
    return result;
}

seal::Ciphertext HomomorphicOps::homoCosineSimilarity(
    const seal::Ciphertext& enc_a,
    const seal::Ciphertext& enc_b,
    size_t dimension) {
    /**
     * Compute cosine similarity.
     * 
     * For pre-normalized vectors, cosine similarity = inner product.
     * 
     * Note: If vectors are not normalized, this will give incorrect results.
     * In practice, vectors should be normalized before encryption.
     */
    
    return homoInnerProduct(enc_a, enc_b, dimension);
}

// =============================================================================
// Basic Operations
// =============================================================================

seal::Ciphertext HomomorphicOps::add(const seal::Ciphertext& enc_a,
                                     const seal::Ciphertext& enc_b) {
    seal::Ciphertext result;
    evaluator_.add(enc_a, enc_b, result);
    return result;
}

seal::Ciphertext HomomorphicOps::subtract(const seal::Ciphertext& enc_a,
                                          const seal::Ciphertext& enc_b) {
    seal::Ciphertext result;
    evaluator_.sub(enc_a, enc_b, result);
    return result;
}

seal::Ciphertext HomomorphicOps::multiply(const seal::Ciphertext& enc_a,
                                          const seal::Ciphertext& enc_b) {
    seal::Ciphertext result;
    evaluator_.multiply(enc_a, enc_b, result);
    evaluator_.relinearize_inplace(result, relin_keys_);
    return result;
}

seal::Ciphertext HomomorphicOps::scalarMultiply(const seal::Ciphertext& enc_a,
                                                double scalar) {
    seal::Ciphertext result = enc_a;
    
    // Encode scalar
    seal::Plaintext scalar_pt;
    encoder_.encode(scalar, result.scale(), scalar_pt);
    
    // Multiply
    evaluator_.multiply_plain_inplace(result, scalar_pt);
    
    return result;
}

seal::Ciphertext HomomorphicOps::negate(const seal::Ciphertext& enc_a) {
    seal::Ciphertext result;
    evaluator_.negate(enc_a, result);
    return result;
}

seal::Ciphertext HomomorphicOps::square(const seal::Ciphertext& enc_a) {
    seal::Ciphertext result;
    evaluator_.square(enc_a, result);
    evaluator_.relinearize_inplace(result, relin_keys_);
    return result;
}

// =============================================================================
// Batch Operations
// =============================================================================

std::vector<seal::Ciphertext> HomomorphicOps::batchInnerProduct(
    const seal::Ciphertext& enc_query,
    const std::vector<seal::Ciphertext>& enc_vectors,
    size_t dimension) {
    
    std::vector<seal::Ciphertext> results;
    results.reserve(enc_vectors.size());
    
    for (const auto& enc_vec : enc_vectors) {
        results.push_back(homoInnerProduct(enc_query, enc_vec, dimension));
    }
    
    return results;
}

std::vector<seal::Ciphertext> HomomorphicOps::batchDistance(
    const seal::Ciphertext& enc_query,
    const std::vector<seal::Ciphertext>& enc_vectors,
    size_t dimension) {
    
    std::vector<seal::Ciphertext> results;
    results.reserve(enc_vectors.size());
    
    for (const auto& enc_vec : enc_vectors) {
        results.push_back(homoDistance(enc_query, enc_vec, dimension));
    }
    
    return results;
}

// =============================================================================
// Utility Operations
// =============================================================================

seal::Ciphertext HomomorphicOps::rotate(const seal::Ciphertext& ct, int k) {
    seal::Ciphertext result;
    evaluator_.rotate_vector(ct, k, galois_keys_, result);
    return result;
}

seal::Ciphertext HomomorphicOps::sumSlots(const seal::Ciphertext& ct, size_t n) {
    /**
     * Sum the first n slots into the first slot.
     * 
     * Uses the efficient tree-based reduction algorithm:
     * - For n = 2^k, we need k rotations and k additions
     * - For general n, we pad to next power of 2
     */
    
    seal::Ciphertext result = ct;
    
    // Find next power of 2 >= n
    size_t n_padded = 1;
    while (n_padded < n) n_padded *= 2;
    
    // Tree-based sum
    for (size_t step = 1; step < n_padded; step *= 2) {
        seal::Ciphertext rotated;
        evaluator_.rotate_vector(result, static_cast<int>(step), 
                                 galois_keys_, rotated);
        evaluator_.add_inplace(result, rotated);
    }
    
    return result;
}

}  // namespace prag