/**
 * @file retrieval_prag2.hpp
 * @brief PRAG-II retrieval engine (interactive with client assistance)
 * 
 * PRAG-II performs interactive retrieval where the client assists in
 * comparison operations by decrypting intermediate results. This achieves
 * higher accuracy at the cost of multiple communication rounds.
 * 
 * Characteristics:
 * - Latency: ~7.91s
 * - Communication: ~78.55 MB
 * - Recall: ~74.45%
 */

#ifndef PRAG_SERVER_RETRIEVAL_PRAG2_HPP
#define PRAG_SERVER_RETRIEVAL_PRAG2_HPP

#include "server/retrieval_engine.hpp"
#include "server/homomorphic_ops.hpp"
#include <functional>

namespace prag {

/**
 * @brief Callback type for client-assisted comparison
 * @param enc_scores Encrypted scores to compare
 * @return Index of the minimum score (selected by client)
 */
using ClientCompareCallback = std::function<size_t(const std::vector<seal::Ciphertext>&)>;

/**
 * @brief Callback type for client-assisted top-k selection
 * @param enc_scores Encrypted scores
 * @param k Number to select
 * @return Indices of top-k minimum scores
 */
using ClientTopKCallback = std::function<std::vector<size_t>(const std::vector<seal::Ciphertext>&, size_t)>;

/**
 * @class RetrievalEnginePRAG2
 * @brief PRAG-II: Interactive retrieval with client-assisted comparison
 */
class RetrievalEnginePRAG2 : public RetrievalEngine {
public:
    /**
     * @brief Constructor
     * @param config Configuration
     * @param homo_ops Homomorphic operations handler
     * @param compare_callback Client callback for comparison
     * @param topk_callback Client callback for top-k selection
     */
    RetrievalEnginePRAG2(const Config& config,
                         std::shared_ptr<HomomorphicOps> homo_ops,
                         ClientCompareCallback compare_callback,
                         ClientTopKCallback topk_callback);
    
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
    ClientCompareCallback compare_callback_;
    ClientTopKCallback topk_callback_;
    
    /**
     * @brief Interactive greedy search in HNSW layer
     * @param enc_query Encrypted query
     * @param cluster Cluster to search
     * @param entry_point Starting node ID
     * @param layer Layer to search
     * @param ef Search width
     * @return Candidate node IDs
     */
    std::vector<std::string> interactiveSearchLayer(
        const seal::Ciphertext& enc_query,
        const EncryptedCluster& cluster,
        const std::string& entry_point,
        int layer,
        size_t ef);
    
    /**
     * @brief Select next entry using client assistance
     * @param enc_query Encrypted query
     * @param candidates Candidate nodes
     * @param cluster Cluster containing nodes
     * @return ID of selected node
     */
    std::string selectNextEntryInteractive(
        const seal::Ciphertext& enc_query,
        const std::vector<std::string>& candidates,
        const EncryptedCluster& cluster);
};

}  // namespace prag

#endif  // PRAG_SERVER_RETRIEVAL_PRAG2_HPP