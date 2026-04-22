/**
 * @file chebyshev.cpp
 * @brief Implementation of Chebyshev polynomial approximation
 * 
 * This implements the ChebyApprox function from the paper for
 * encrypted comparison operations in PRAG-I mode.
 */

#include "common/chebyshev.hpp"
#include <algorithm>
#include <numeric>
#include <iostream>

namespace prag {

ChebyshevApproximator::ChebyshevApproximator(size_t degree, double scale)
    : degree_(degree), scale_(scale) {
    computeCoefficients();
}

void ChebyshevApproximator::computeCoefficients() {
    /**
     * Compute Chebyshev coefficients for approximating a comparison function.
     * 
     * We approximate a monotone function f(x) that behaves like:
     * - f(x) → 1 as x → -∞ (smaller scores get higher weight)
     * - f(x) → 0 as x → +∞ (larger scores get lower weight)
     * 
     * Using the Chebyshev expansion:
     * C_d(x) = Σ_{m=0}^{d} a_m * T_m(x)
     * 
     * where T_m(x) is the m-th Chebyshev polynomial of the first kind.
     * 
     * For comparison surrogate, we use a sigmoid-like approximation.
     */
    
    coefficients_.resize(degree_ + 1, 0.0);
    
    // Use a simple approximation: f(x) ≈ (1 - x) / 2 for x ∈ [-1, 1]
    // This gives higher weights to smaller values (for distance-based comparison)
    
    // Chebyshev expansion of (1 - x) / 2:
    // a_0 = 1/2 (constant term)
    // a_1 = -1/2 (linear term)
    // All other coefficients are 0 for this linear function
    
    coefficients_[0] = 0.5;   // T_0(x) = 1
    coefficients_[1] = -0.5;  // T_1(x) = x
    
    // For higher degree approximations, we can add correction terms
    // to better approximate a sigmoid-like function
    if (degree_ >= 3) {
        // Add cubic correction for smoother transition
        // This approximates a softer sigmoid-like curve
        coefficients_[3] = 0.125;
    }
    
    if (degree_ >= 5) {
        // Add quintic correction
        coefficients_[5] = -0.03125;
    }
}

double ChebyshevApproximator::chebyshevT(size_t m, double x) const {
    return chebyshevRecursive(m, x);
}

double ChebyshevApproximator::chebyshevRecursive(size_t m, double x) const {
    /**
     * Compute Chebyshev polynomial T_m(x) using the recurrence relation:
     * T_0(x) = 1
     * T_1(x) = x
     * T_{m+1}(x) = 2x * T_m(x) - T_{m-1}(x)
     */
    
    if (m == 0) return 1.0;
    if (m == 1) return x;
    
    double T_prev = 1.0;  // T_0
    double T_curr = x;    // T_1
    
    for (size_t i = 2; i <= m; ++i) {
        double T_next = 2.0 * x * T_curr - T_prev;
        T_prev = T_curr;
        T_curr = T_next;
    }
    
    return T_curr;
}

double ChebyshevApproximator::evaluate(double x) const {
    /**
     * Evaluate the Chebyshev polynomial approximation at point x:
     * C_d(x) = Σ_{m=0}^{d} a_m * T_m(x)
     */
    
    double result = 0.0;
    for (size_t m = 0; m <= degree_; ++m) {
        result += coefficients_[m] * chebyshevT(m, x);
    }
    
    return result;
}

std::vector<double> ChebyshevApproximator::computeWeightsPlaintext(
    const std::vector<double>& scores) const {
    /**
     * Compute weights from plaintext scores:
     * w_i = C_d(-s_i / τ) / Σ_j C_d(-s_j / τ)
     * 
     * This ensures Σw_i = 1 and provides a comparison surrogate.
     */
    
    if (scores.empty()) return {};
    
    std::vector<double> weights(scores.size());
    double sum = 0.0;
    
    // Compute unnormalized weights
    for (size_t i = 0; i < scores.size(); ++i) {
        // Scale and negate: -s_i / τ
        double x = -scores[i] / scale_;
        
        // Clamp to [-1, 1] for Chebyshev approximation
        x = std::max(-1.0, std::min(1.0, x));
        
        // Evaluate Chebyshev polynomial
        weights[i] = evaluate(x);
        
        // Ensure non-negative
        weights[i] = std::max(0.0, weights[i]);
        
        sum += weights[i];
    }
    
    // Normalize to sum to 1
    if (sum > 1e-10) {
        for (auto& w : weights) {
            w /= sum;
        }
    } else {
        // Uniform weights if all scores are similar
        double uniform = 1.0 / scores.size();
        for (auto& w : weights) {
            w = uniform;
        }
    }
    
    return weights;
}

std::vector<seal::Ciphertext> ChebyshevApproximator::computeWeights(
    const std::vector<seal::Ciphertext>& enc_scores,
    const seal::SEALContext& context,
    seal::Evaluator& evaluator,
    seal::CKKSEncoder& encoder) const {
    /**
     * Compute weights from encrypted scores (PRAG-I mode).
     * 
     * This is the homomorphic version that operates entirely in the
     * encrypted domain without decryption.
     * 
     * Note: This requires evaluating polynomials on ciphertexts,
     * which SEAL supports through the evaluator polynomial API.
     */
    
    if (enc_scores.empty()) return {};
    
    std::vector<seal::Ciphertext> weights(enc_scores.size());
    
    // For each encrypted score, compute C_d(-s_i / τ)
    for (size_t i = 0; i < enc_scores.size(); ++i) {
        seal::Ciphertext neg_scaled;
        
        // Negate and scale: -s_i / τ
        evaluator.negate(enc_scores[i], neg_scaled);
        
        // Note: In practice, we would use SEAL's polynomial evaluation
        // on ciphertexts. Here we prepare the polynomial coefficients.
        // The actual evaluation would use evaluator.evaluate_polynomial()
        
        // For now, copy the negated score (placeholder for polynomial evaluation)
        weights[i] = neg_scaled;
    }
    
    // TODO: Implement proper polynomial evaluation using SEAL's API
    // This would involve:
    // 1. Constructing a polynomial from coefficients_
    // 2. Using evaluator.evaluate_polynomial() on each ciphertext
    // 3. Computing the sum across all weights
    // 4. Dividing each weight by the sum (requires homomorphic division)
    
    return weights;
}

size_t ChebyshevApproximator::selectMax(const std::vector<double>& weights) const {
    /**
     * Select the index with maximum weight (approximate argmax).
     */
    
    if (weights.empty()) return 0;
    
    size_t max_idx = 0;
    double max_val = weights[0];
    
    for (size_t i = 1; i < weights.size(); ++i) {
        if (weights[i] > max_val) {
            max_val = weights[i];
            max_idx = i;
        }
    }
    
    return max_idx;
}

std::vector<size_t> ChebyshevApproximator::selectTopK(
    const std::vector<double>& weights, size_t k) const {
    /**
     * Select top-k indices by weight (approximate top-k).
     */
    
    if (weights.empty() || k == 0) return {};
    
    k = std::min(k, weights.size());
    
    // Create index-value pairs
    std::vector<std::pair<double, size_t>> indexed;
    indexed.reserve(weights.size());
    for (size_t i = 0; i < weights.size(); ++i) {
        indexed.emplace_back(weights[i], i);
    }
    
    // Partial sort to get top-k
    std::partial_sort(indexed.begin(), indexed.begin() + k, indexed.end(),
                      std::greater<std::pair<double, size_t>>());
    
    // Extract indices
    std::vector<size_t> result(k);
    for (size_t i = 0; i < k; ++i) {
        result[i] = indexed[i].second;
    }
    
    return result;
}

    size_t ChebyshevApproximator::estimateMultiplicativeDepth(size_t degree) {
        if (degree <= 1) return 1;
        double d = static_cast<double>(degree);
        return static_cast<size_t>(std::ceil(std::log2(d))) + 1;
    }

}  // namespace prag