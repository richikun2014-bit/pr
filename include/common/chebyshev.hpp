/**
 * @file chebyshev.hpp
 * @brief Chebyshev polynomial approximation for encrypted comparison
 * 
 * This module implements Chebyshev polynomial approximation for
 * comparison operations in the encrypted domain (PRAG-I mode).
 * The approximation enables ranking without decryption.
 */

#ifndef PRAG_COMMON_CHEBYSHEV_HPP
#define PRAG_COMMON_CHEBYSHEV_HPP

#include <vector>
#include <cmath>
#include <seal/seal.h>
#include "config.hpp"

namespace prag {

/**
 * @class ChebyshevApproximator
 * @brief Chebyshev polynomial approximation for encrypted comparison
 * 
 * This class implements the ChebyApprox function from the paper:
 * 
 * ChebyApprox(s_i) := w_i = C_d(-s_i / τ) / Σ_j C_d(-s_j / τ)
 * 
 * where C_d is a degree-d Chebyshev polynomial approximation of a
 * monotone comparison surrogate. The resulting weights satisfy
 * Σw_i = 1 and provide an HE-friendly surrogate for comparison-based ranking.
 */
class ChebyshevApproximator {
public:
    /**
     * @brief Constructor
     * @param degree Degree of Chebyshev polynomial (d in paper)
     * @param scale Scaling parameter (τ in paper)
     */
    ChebyshevApproximator(size_t degree = 5, double scale = 1.0);
    
    /**
     * @brief Compute Chebyshev polynomial coefficients
     * 
     * Computes coefficients for approximating a comparison function
     * over the interval [-1, 1] using Chebyshev polynomials of the first kind.
     */
    void computeCoefficients();
    
    /**
     * @brief Evaluate Chebyshev polynomial at a point
     * @param x Input value
     * @return Polynomial value C_d(x)
     */
    double evaluate(double x) const;
    
    /**
     * @brief Compute weights from encrypted scores (PRAG-I)
     * 
     * This is the main function for PRAG-I mode. It computes:
     * w_i = C_d(-s_i / τ) / Σ_j C_d(-s_j / τ)
     * 
     * @param enc_scores Encrypted similarity scores
     * @param context SEAL context
     * @param evaluator SEAL evaluator
     * @param encoder SEAL encoder
     * @return Encrypted weights (sum to 1)
     */
    std::vector<seal::Ciphertext> computeWeights(
        const std::vector<seal::Ciphertext>& enc_scores,
        const seal::SEALContext& context,
        seal::Evaluator& evaluator,
        seal::CKKSEncoder& encoder) const;
    
    /**
     * @brief Compute weights from plaintext scores (for testing)
     * @param scores Plaintext similarity scores
     * @return Weights (sum to 1)
     */
    std::vector<double> computeWeightsPlaintext(
        const std::vector<double>& scores) const;
    
    /**
     * @brief Select index with maximum weight (approximate argmax)
     * @param weights Weights from computeWeights
     * @return Index with maximum weight
     */
    size_t selectMax(const std::vector<double>& weights) const;
    
    /**
     * @brief Select top-k indices by weight (approximate top-k)
     * @param weights Weights from computeWeights
     * @param k Number to select
     * @return Indices sorted by weight (descending)
     */
    std::vector<size_t> selectTopK(
        const std::vector<double>& weights, size_t k) const;
    
    /**
     * @brief Get polynomial degree
     * @return Degree d
     */
    size_t getDegree() const { return degree_; }
    
    /**
     * @brief Get scaling parameter
     * @return Scale τ
     */
    double getScale() const { return scale_; }
    
    /**
     * @brief Get polynomial coefficients
     * @return Coefficients a_m
     */
    const std::vector<double>& getCoefficients() const { return coefficients_; }

    /**
     * @brief Estimate required multiplicative depth for evaluating a degree-d
     * Chebyshev polynomial homomorphically.
     *
     * Conservative estimate: depth ≈ ceil(log2(degree)) + 1
     */
    static size_t estimateMultiplicativeDepth(size_t degree);

private:
    size_t degree_;              ///< Polynomial degree d
    double scale_;               ///< Scaling parameter τ
    std::vector<double> coefficients_;  ///< Chebyshev coefficients a_m
    
    /**
     * @brief Compute m-th Chebyshev polynomial of the first kind
     * @param m Polynomial order
     * @param x Input value
     * @return T_m(x)
     */
    double chebyshevT(size_t m, double x) const;
    
    /**
     * @brief Compute Chebyshev polynomial recursively
     * T_0(x) = 1, T_1(x) = x, T_{m+1}(x) = 2x*T_m(x) - T_{m-1}(x)
     * @param m Polynomial order
     * @param x Input value
     * @return T_m(x)
     */
    double chebyshevRecursive(size_t m, double x) const;
};

/**
 * @brief Compute inner product of two vectors
 * @param a First vector
 * @param b Second vector
 * @return Inner product
 */
inline double innerProduct(const std::vector<double>& a, 
                           const std::vector<double>& b) {
    double result = 0.0;
    size_t n = std::min(a.size(), b.size());
    for (size_t i = 0; i < n; ++i) {
        result += a[i] * b[i];
    }
    return result;
}

/**
 * @brief Compute cosine similarity between two vectors
 * @param a First vector
 * @param b Second vector
 * @return Cosine similarity
 */
inline double cosineSimilarity(const std::vector<double>& a,
                               const std::vector<double>& b) {
    double ip = innerProduct(a, b);
    double norm_a = std::sqrt(innerProduct(a, a));
    double norm_b = std::sqrt(innerProduct(b, b));
    if (norm_a < 1e-10 || norm_b < 1e-10) return 0.0;
    return ip / (norm_a * norm_b);
}

/**
 * @brief Normalize a vector to unit length
 * @param v Vector to normalize (in-place)
 */
inline void normalize(std::vector<double>& v) {
    double norm = std::sqrt(innerProduct(v, v));
    if (norm > 1e-10) {
        for (auto& x : v) {
            x /= norm;
        }
    }
}

}  // namespace prag

#endif  // PRAG_COMMON_CHEBYSHEV_HPP