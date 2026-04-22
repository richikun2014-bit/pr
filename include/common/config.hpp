/**
 * @file config.hpp
 * @brief Configuration parameters for PRAG system
 * 
 * This file defines all configuration parameters including CKKS parameters,
 * system parameters, and operation mode selection for both PRAG-I and PRAG-II.
 */

#ifndef PRAG_COMMON_CONFIG_HPP
#define PRAG_COMMON_CONFIG_HPP

#include <vector>
#include <string>
#include <cmath>
#include <fstream>
#include <sstream>

namespace prag {

/**
 * @enum PRAGMode
 * @brief Operation mode for PRAG system
 * 
 * PRAG_I: Non-interactive mode using Chebyshev polynomial approximation
 *         - Lower latency (~1.29s)
 *         - Lower communication cost (~4.12 MB)
 *         - Approximate ranking
 * 
 * PRAG_II: Interactive mode with client-assisted exact comparison
 *          - Higher accuracy (~74.45% recall)
 *          - Multiple communication rounds
 *          - Exact ranking
 */
enum class PRAGMode {
    PRAG_I = 1,   ///< Non-interactive, Chebyshev approximation
    PRAG_II = 2   ///< Interactive, client-assisted exact comparison
};

/**
 * @struct CKKSParams
 * @brief CKKS homomorphic encryption parameters
 * 
 * These parameters control the security level and noise budget of the
 * CKKS scheme. The polynomial modulus degree N determines the number
 * of slots available for packed encoding.
 */
struct CKKSParams {
    size_t poly_modulus_degree = 8192;  ///< Polynomial modulus degree N
    std::vector<int> coeff_modulus_bits = {60, 40, 40, 60};  ///< Coefficient modulus chain
    double scale = std::pow(2.0, 40);   ///< Scaling factor Δ for encoding
    size_t security_level = 128;        ///< Security parameter λ in bits
    
    /**
     * @brief Calculate total multiplicative depth from coefficient modulus
     * @return Total depth supported by the parameter set
     */
    size_t getMultiplicativeDepth() const {
        return coeff_modulus_bits.size() - 1;
    }
};

/**
 * @struct SystemParams
 * @brief System-level parameters for PRAG operations
 * 
 * These parameters control the clustering, HNSW index structure,
 * and retrieval behavior.
 */
struct SystemParams {
    // Clustering parameters
    size_t n_clusters = 100;            ///< Number of clusters C
    size_t kmeans_iterations = 10;      ///< K-means iterations T
    
    // Chebyshev approximation parameters (PRAG-I specific)
    size_t chebyshev_degree = 5;        ///< Chebyshev polynomial degree d
    double chebyshev_scale = 1.0;       ///< Chebyshev scaling parameter τ
    
    // Retrieval parameters
    size_t top_k = 10;                  ///< Number of results to return K
    size_t n_probe = 5;                 ///< Number of clusters to probe C_probe
    size_t n_sub_queries = 3;           ///< Number of sub-queries per cluster k_sub
    
    // HNSW parameters
    size_t hnsw_max_degree = 16;        ///< Maximum degree M in HNSW
    size_t hnsw_max_layers = 5;         ///< Maximum layers L in HNSW
    size_t hnsw_ef_construction = 200;  ///< EF parameter for construction
    size_t hnsw_ef_search = 50;         ///< EF parameter for search
    
    // Interactive mode parameters (PRAG-II specific)
    size_t max_interactive_rounds = 100;  ///< Maximum communication rounds
    
    // Access pattern mitigation
    double obfuscation_rate = 0.3;      ///< Fraction of dummy traversals ρ
    size_t reencryption_epoch = 1000;   ///< Queries per re-encryption epoch E
};

/**
 * @class Config
 * @brief Main configuration class combining all parameters
 * 
 * This class provides a unified interface for managing all configuration
 * parameters and supports runtime mode switching between PRAG-I and PRAG-II.
 */
class Config {
public:
    /**
     * @brief Default constructor with default parameters
     */
    Config() = default;
    
    /**
     * @brief Constructor with specific mode
     * @param mode Operation mode (PRAG_I or PRAG_II)
     */
    explicit Config(PRAGMode mode) : mode_(mode) {}
    
    // Getters
    PRAGMode getMode() const { return mode_; }
    const CKKSParams& getCKKSParams() const { return ckks_params_; }
    const SystemParams& getSystemParams() const { return system_params_; }
    
    // Setters
    void setMode(PRAGMode mode) { mode_ = mode; }
    void setCKKSParams(const CKKSParams& params) { ckks_params_ = params; }
    void setSystemParams(const SystemParams& params) { system_params_ = params; }
    
    /**
     * @brief Check if running in PRAG-I mode
     * @return true if PRAG-I mode
     */
    bool isPRAG1() const { return mode_ == PRAGMode::PRAG_I; }
    
    /**
     * @brief Check if running in PRAG-II mode
     * @return true if PRAG-II mode
     */
    bool isPRAG2() const { return mode_ == PRAGMode::PRAG_II; }
    
    /**
     * @brief Load configuration from file
     * @param path Path to configuration file
     * @return true on success
     */
    bool loadFromFile(const std::string& path);
    
    /**
     * @brief Save configuration to file
     * @param path Path to output file
     * @return true on success
     */
    bool saveToFile(const std::string& path) const;
    
    /**
     * @brief Get mode name as string
     * @return "PRAG-I" or "PRAG-II"
     */
    std::string getModeName() const {
        return mode_ == PRAGMode::PRAG_I ? "PRAG-I" : "PRAG-II";
    }

private:
    PRAGMode mode_ = PRAGMode::PRAG_I;  ///< Current operation mode
    CKKSParams ckks_params_;             ///< CKKS encryption parameters
    SystemParams system_params_;         ///< System-level parameters
};

}  // namespace prag

#endif  // PRAG_COMMON_CONFIG_HPP