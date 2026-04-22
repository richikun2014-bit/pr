/**
 * @file retrieval_prag2.cpp
 * @brief Implementation of PRAG-II retrieval engine
 */

#include "server/retrieval_prag2.hpp"
#include <set>
#include <iostream>

namespace prag {

RetrievalEnginePRAG2::RetrievalEnginePRAG2(
    const Config& config,
    std::shared_ptr<HomomorphicOps> homo_ops,
    ClientCompareCallback compare_callback,
    ClientTopKCallback topk_callback)
    : config_(config),
      homo_ops_(homo_ops),
      compare_callback_(compare_callback),
      topk_callback_(topk_callback) {
}

std::vector<SearchResult> RetrievalEnginePRAG2::search(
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
    
    return all_results;
}

std::vector<SearchResult> RetrievalEnginePRAG2::searchCluster(
    const seal::Ciphertext& enc_query,
    const EncryptedCluster& cluster,
    size_t top_k) {
    
    const auto& params = config_.getSystemParams();
    std::vector<SearchResult> results;
    
    if (cluster.nodes.empty() || cluster.entry_point_id.empty()) {
        return results;
    }
    
    // Hierarchical search with client-assisted comparison
    std::string entry_point = cluster.entry_point_id;
    
    // Search from max_layer down to layer 1
    for (int layer = cluster.max_layer; layer >= 1; --layer) {
        auto candidates = interactiveSearchLayer(enc_query, cluster, 
                                                  entry_point, layer,
                                                  params.hnsw_ef_search);
        if (!candidates.empty()) {
            // Select next entry point using client assistance
            entry_point = selectNextEntryInteractive(enc_query, candidates, cluster);
        }
    }
    
    // Final search at layer 0
    auto final_candidates = interactiveSearchLayer(enc_query, cluster, 
                                                    entry_point, 0,
                                                    params.hnsw_ef_search);
    
    // Compute encrypted scores for candidates
    std::vector<seal::Ciphertext> enc_scores;
    for (const auto& node_id : final_candidates) {
        const EncryptedNode* node = cluster.getNode(node_id);
        if (node && !node->is_deleted) {
            auto enc_score = homo_ops_->homoInnerProduct(
                enc_query, node->enc_vector.ciphertext,
                node->enc_vector.dimension);
            enc_scores.push_back(enc_score);
        }
    }
    
    // Use client callback to select top-k
    auto top_indices = topk_callback_(enc_scores, top_k);
    
    // Build results
    for (size_t idx : top_indices) {
        if (idx < final_candidates.size()) {
            SearchResult result;
            result.doc_id = final_candidates[idx];
            result.cluster_id = cluster.cluster_id;
            result.enc_score = enc_scores[idx];
            results.push_back(result);
        }
    }
    
    return results;
}

std::vector<std::string> RetrievalEnginePRAG2::interactiveSearchLayer(
    const seal::Ciphertext& enc_query,
    const EncryptedCluster& cluster,
    const std::string& entry_point,
    int layer,
    size_t ef) {
    
    std::vector<std::string> candidates;
    std::set<std::string> visited;
    
    candidates.push_back(entry_point);
    visited.insert(entry_point);
    
    // Interactive greedy search
    while (candidates.size() < ef) {
        // Get neighbors at this layer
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
        
        // Select closest using client assistance
        std::string closest = selectNextEntryInteractive(enc_query, neighbors, cluster);
        candidates.push_back(closest);
    }
    
    return candidates;
}

std::string RetrievalEnginePRAG2::selectNextEntryInteractive(
    const seal::Ciphertext& enc_query,
    const std::vector<std::string>& candidates,
    const EncryptedCluster& cluster) {
    
    if (candidates.empty()) return "";
    if (candidates.size() == 1) return candidates[0];
    
    // Compute encrypted distances
    std::vector<seal::Ciphertext> enc_distances;
    for (const auto& cand_id : candidates) {
        const EncryptedNode* node = cluster.getNode(cand_id);
        if (node) {
            auto enc_dist = homo_ops_->homoDistance(
                enc_query, node->enc_vector.ciphertext,
                node->enc_vector.dimension);
            enc_distances.push_back(enc_dist);
        }
    }
    
    // Use client callback to select minimum
    size_t min_idx = compare_callback_(enc_distances);
    
    return candidates[min_idx];
}

}  // namespace prag