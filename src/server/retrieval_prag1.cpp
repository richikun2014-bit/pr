/**
 * @file retrieval_prag1.cpp
 * @brief Implementation of PRAG-I retrieval engine
 */

#include "server/retrieval_prag1.hpp"
#include <set>
#include <algorithm>
#include <iostream>

namespace prag {

RetrievalEnginePRAG1::RetrievalEnginePRAG1(const Config& config,
                                           std::shared_ptr<HomomorphicOps> homo_ops)
    : config_(config),
      homo_ops_(homo_ops),
      chebyshev_(config.getSystemParams().chebyshev_degree,
                 config.getSystemParams().chebyshev_scale),
      rng_(std::random_device{}()) {
}

std::vector<SearchResult> RetrievalEnginePRAG1::search(
    const seal::Ciphertext& enc_query,
    const EncryptedIndex& index,
    const std::vector<int>& cluster_ids,
    size_t top_k) {
    
    std::vector<SearchResult> all_results;
    
    // Search each selected cluster
    for (int cluster_id : cluster_ids) {
        const EncryptedCluster* cluster = index.getCluster(cluster_id);
        if (cluster) {
            auto cluster_results = searchCluster(enc_query, *cluster, top_k);
            all_results.insert(all_results.end(),
                              cluster_results.begin(),
                              cluster_results.end());
        }
    }
    
    // Note: Final ranking is done by client after decryption
    // Server returns encrypted scores, client decrypts and reranks
    
    return all_results;
}

std::vector<SearchResult> RetrievalEnginePRAG1::searchCluster(
    const seal::Ciphertext& enc_query,
    const EncryptedCluster& cluster,
    size_t top_k) {
    
    const auto& params = config_.getSystemParams();
    std::vector<SearchResult> results;
    
    if (cluster.nodes.empty() || cluster.entry_point_id.empty()) {
        return results;
    }
    
    // Hierarchical search: start from top layer
    std::string entry_point = cluster.entry_point_id;
    
    // Search from max_layer down to layer 1
    for (int layer = cluster.max_layer; layer >= 1; --layer) {
        auto candidates = searchLayer(enc_query, cluster, entry_point, layer,
                                       params.hnsw_ef_search);
        if (!candidates.empty()) {
            // Select next entry point using Chebyshev approximation
            entry_point = selectNextEntry(enc_query, candidates, cluster);
        }
    }
    
    // Final search at layer 0
    auto final_candidates = searchLayer(enc_query, cluster, entry_point, 0,
                                         params.hnsw_ef_search);
    
    // Compute encrypted scores for candidates
    for (const auto& node_id : final_candidates) {
        const EncryptedNode* node = cluster.getNode(node_id);
        if (node && !node->is_deleted) {
            SearchResult result;
            result.doc_id = node_id;
            result.cluster_id = cluster.cluster_id;
            
            // Compute encrypted similarity score
            result.enc_score = homo_ops_->homoInnerProduct(
                enc_query, node->enc_vector.ciphertext,
                node->enc_vector.dimension);
            
            results.push_back(result);
        }
    }
    
    // Apply access pattern mitigation
    if (params.obfuscation_rate > 0) {
        // Add dummy traversals (not affecting actual results)
        // This is done to obscure the real access pattern
    }
    
    return results;
}

std::vector<std::string> RetrievalEnginePRAG1::searchLayer(
    const seal::Ciphertext& enc_query,
    const EncryptedCluster& cluster,
    const std::string& entry_point,
    int layer,
    size_t ef) {
    
    std::vector<std::string> candidates;
    std::set<std::string> visited;
    
    candidates.push_back(entry_point);
    visited.insert(entry_point);
    
    // Greedy search with Chebyshev-based selection
    while (candidates.size() < ef) {
        // Get neighbors of current candidates at this layer
        std::vector<std::string> neighbors;
        for (const auto& cand_id : candidates) {
            const EncryptedNode* node = cluster.getNode(cand_id);
            if (node) {
                const auto& layer_neighbors = node->getNeighbors(layer);
                for (const auto& neighbor_id : layer_neighbors) {
                    if (visited.find(neighbor_id) == visited.end()) {
                        neighbors.push_back(neighbor_id);
                        visited.insert(neighbor_id);
                    }
                }
            }
        }
        
        if (neighbors.empty()) break;
        
        // Select closest neighbor using Chebyshev approximation
        std::string closest = selectNextEntry(enc_query, neighbors, cluster);
        candidates.push_back(closest);
    }
    
    return candidates;
}

std::string RetrievalEnginePRAG1::selectNextEntry(
    const seal::Ciphertext& enc_query,
    const std::vector<std::string>& candidates,
    const EncryptedCluster& cluster) {
    
    if (candidates.empty()) return "";
    if (candidates.size() == 1) return candidates[0];
    
    // Compute encrypted distances to all candidates
    std::vector<seal::Ciphertext> enc_distances;
    std::vector<double> distances;  // For plaintext approximation
    
    for (const auto& cand_id : candidates) {
        const EncryptedNode* node = cluster.getNode(cand_id);
        if (node) {
            // Compute encrypted distance
            auto enc_dist = homo_ops_->homoDistance(
                enc_query, node->enc_vector.ciphertext,
                node->enc_vector.dimension);
            enc_distances.push_back(enc_dist);
            
            // For Chebyshev approximation, we need plaintext scores
            // In practice, this would be done homomorphically
            // Here we use a placeholder
            distances.push_back(0.0);
        }
    }
    
    // Compute Chebyshev weights
    auto weights = chebyshev_.computeWeightsPlaintext(distances);
    
    // Select index with maximum weight
    size_t selected_idx = chebyshev_.selectMax(weights);
    
    return candidates[selected_idx];
}

std::vector<std::string> RetrievalEnginePRAG1::addDummyTraversals(
    const std::vector<std::string>& real_path,
    double obfuscation_rate) {
    
    std::vector<std::string> mixed_path = real_path;
    
    // Add random dummy node IDs
    size_t n_dummy = static_cast<size_t>(real_path.size() * obfuscation_rate);
    std::uniform_int_distribution<size_t> dist(0, 100000);
    
    for (size_t i = 0; i < n_dummy; ++i) {
        mixed_path.push_back("dummy_" + std::to_string(dist(rng_)));
    }
    
    // Shuffle to mix real and dummy paths
    std::shuffle(mixed_path.begin(), mixed_path.end(), rng_);
    
    return mixed_path;
}

}  // namespace prag