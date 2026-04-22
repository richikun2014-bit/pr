/**
 * @file update_prag2.cpp
 * @brief Implementation of PRAG-II update engine
 */

#include "server/update_prag2.hpp"
#include <cmath>

namespace prag {

UpdateEnginePRAG2::UpdateEnginePRAG2(
    const Config& config,
    std::shared_ptr<HomomorphicOps> homo_ops,
    ClientCompareCallback compare_callback)
    : config_(config),
      homo_ops_(homo_ops),
      compare_callback_(compare_callback),
      rng_(std::random_device{}()) {
}

bool UpdateEnginePRAG2::insert(const EncryptedVector& enc_vector,
                               EncryptedIndex& index,
                               int cluster_id) {
    auto* cluster = index.getMutableCluster(cluster_id);
    if (!cluster) return false;
    
    return interactiveInsert(*cluster, enc_vector);
}

bool UpdateEnginePRAG2::remove(const std::string& vector_id,
                               EncryptedIndex& index) {
    // Same mark-and-sweep deletion as PRAG-I
    for (auto& cluster : index.clusters) {
        auto* node = cluster.getMutableNode(vector_id);
        if (node) {
            node->is_deleted = true;
            return true;
        }
    }
    return false;
}

bool UpdateEnginePRAG2::interactiveInsert(EncryptedCluster& cluster,
                                          const EncryptedVector& enc_vector) {
    const auto& params = config_.getSystemParams();
    
    // Create new node
    EncryptedNode new_node;
    new_node.id = enc_vector.id;
    new_node.enc_vector = enc_vector;
    new_node.max_layer = randomLayer();
    
    std::string entry_point = cluster.entry_point_id;
    
    // Traverse from top layer down
    for (int layer = cluster.max_layer; layer > new_node.max_layer; --layer) {
        if (entry_point.empty()) break;
        
        const EncryptedNode* ep_node = cluster.getNode(entry_point);
        if (!ep_node) break;
        
        const auto& neighbors = ep_node->getNeighbors(layer);
        if (neighbors.empty()) continue;
        
        // Compute encrypted distances
        std::vector<seal::Ciphertext> enc_distances;
        for (const auto& neighbor_id : neighbors) {
            const EncryptedNode* neighbor = cluster.getNode(neighbor_id);
            if (neighbor) {
                auto dist = homo_ops_->homoDistance(
                    enc_vector.ciphertext, neighbor->enc_vector.ciphertext,
                    enc_vector.dimension);
                enc_distances.push_back(dist);
            }
        }
        
        // Use client callback to select closest
        if (!enc_distances.empty()) {
            size_t min_idx = compare_callback_(enc_distances);
            if (min_idx < neighbors.size()) {
                entry_point = neighbors[min_idx];
            }
        }
    }
    
    // Connect at layers
    for (int layer = std::min(new_node.max_layer, cluster.max_layer); layer >= 0; --layer) {
        if (entry_point.empty()) {
            if (cluster.nodes.empty()) {
                entry_point = new_node.id;
                cluster.entry_point_id = new_node.id;
            }
            break;
        }
        
        std::vector<std::string> candidates;
        const EncryptedNode* ep_node = cluster.getNode(entry_point);
        if (ep_node) {
            candidates = ep_node->getNeighbors(layer);
            candidates.push_back(entry_point);
        }
        
        // Compute distances and use client callback for selection
        std::vector<seal::Ciphertext> enc_distances;
        for (const auto& cand_id : candidates) {
            const EncryptedNode* cand_node = cluster.getNode(cand_id);
            if (cand_node && !cand_node->is_deleted) {
                auto dist = homo_ops_->homoDistance(
                    enc_vector.ciphertext, cand_node->enc_vector.ciphertext,
                    enc_vector.dimension);
                enc_distances.push_back(dist);
            }
        }
        
        // Select top M using client assistance
        size_t M = params.hnsw_max_degree;
        std::vector<std::string> selected_neighbors;
        
        // For simplicity, select first M valid candidates
        // In practice, would use client callback for ranking
        for (size_t i = 0; i < candidates.size() && selected_neighbors.size() < M; ++i) {
            const EncryptedNode* cand_node = cluster.getNode(candidates[i]);
            if (cand_node && !cand_node->is_deleted) {
                selected_neighbors.push_back(candidates[i]);
            }
        }
        
        // Add bidirectional links
        for (const auto& neighbor_id : selected_neighbors) {
            new_node.addNeighbor(layer, neighbor_id);
            auto* neighbor = cluster.getMutableNode(neighbor_id);
            if (neighbor) {
                neighbor->addNeighbor(layer, new_node.id);
            }
        }
        
        if (!selected_neighbors.empty()) {
            entry_point = selected_neighbors[0];
        }
    }
    
    cluster.nodes[new_node.id] = new_node;
    cluster.member_ids.push_back(new_node.id);
    
    if (new_node.max_layer > cluster.max_layer) {
        cluster.max_layer = new_node.max_layer;
        cluster.entry_point_id = new_node.id;
    }
    
    return true;
}

int UpdateEnginePRAG2::randomLayer() {
    const auto& params = config_.getSystemParams();
    double mL = 1.0 / std::log(params.hnsw_max_degree);
    
    std::uniform_real_distribution<double> dist(0.0, 1.0);
    double r = dist(rng_);
    
    int layer = static_cast<int>(std::floor(-std::log(r) * mL));
    return std::min(layer, static_cast<int>(params.hnsw_max_layers) - 1);
}

}  // namespace prag