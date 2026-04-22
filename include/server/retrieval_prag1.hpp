/**
 * @file retrieval_prag1.hpp
 * @brief PRAG-I retrieval engine (non-interactive with Chebyshev approximation)
 * 
 * PRAG-I performs fully homomorphic retrieval using Chebyshev polynomial
 * approximation for comparison operations. No client interaction is needed
 * during the search process.
 * 
 * Characteristics:
 * - Latency: ~1.29s
 * - Communication: ~4.12 MB
 * - Recall: ~72.45%
 */

#ifndef PRAG_SERVER_RETRIEVAL_PRAG1_HPP
#define PRAG_SERVER_RETRIEVAL_PRAG1_HPP

#include "server/retrieval_engine.hpp"
#include "server/homomorphic_ops.hpp"
#include "common/chebyshev.hpp"
#include <random>

namespace prag {

/**
 * @class RetrievalEnginePRAG1
 * @brief PRAG-I: Non-interactive retrieval with Chebyshev approximation
 */
class RetrievalEnginePRAG1 : public RetrievalEngine {
public:
    /**
     * @brief Constructor
     * @param config Configuration
     * @param homo_ops Homomorphic operations handler
     */
    RetrievalEnginePRAG1(const Config& config,
                         std::shared_ptr<HomomorphicOps> homo_ops);
    
    std::vector<SearchResult> search(
        const seal::Ciphertext& enc_query,
        const EncryptedIndex& index,
        const std::vector<int>& cluster_ids,
        size_t top_k) override;
    
    std::vector<SearchResult> searchCluster(
        const seal::Ciphertext& enc_query,
        const EncryptedCluster& cluster,
        size_t top_k) override;
    
    const Config& getConfig() const override { return config_; }

private:
    Config config_;
    std::shared_ptr<HomomorphicOps> homo_ops_;
    ChebyshevApproximator chebyshev_;
    std::mt19937 rng_;
    
    /**
     * @brief Greedy search in HNSW layer
     * @param enc_query Encrypted query
     * @param cluster Cluster to search
     * @param entry_point Starting node ID
     * @param layer Layer to search
     * @param ef Search width
     * @return Candidate node IDs
     */
    std::vector<std::string> searchLayer(
        const seal::Ciphertext& enc_query,
        const EncryptedCluster& cluster,
        const std::string& entry_point,
        int layer,
        size_t ef);
    
    /**
     * @brief Select next entry using Chebyshev approximation
     * @param enc_query Encrypted query
     * @param candidates Candidate nodes
     * @param cluster Cluster containing nodes
     * @return ID of selected node
     */
    std::string selectNextEntry(
        const seal::Ciphertext& enc_query,
        const std::vector<std::string>& candidates,
        const EncryptedCluster& cluster);
    
    /**
     * @brief Add dummy traversals for access pattern mitigation
     * @param real_path Real traversal path
     * @param obfuscation_rate Fraction of dummy paths
     * @return Mixed path
     */
    std::vector<std::string> addDummyTraversals(
        const std::vector<std::string>& real_path,
        double obfuscation_rate);
};

}  // namespace prag

#endif  // PRAG_SERVER_RETRIEVAL_PRAG1_HPP