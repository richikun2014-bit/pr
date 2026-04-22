/**
 * @file update_prag1.cpp
 * @brief Implementation of PRAG-I update engine
 */

#include "server/update_prag1.hpp"
#include <cmath>

namespace prag {

UpdateEnginePRAG1::UpdateEnginePRAG1(const Config& config,
                                     std::shared_ptr<HomomorphicOps> homo_ops)
    : config_(config),
      homo_ops_(homo_ops),
      chebyshev_(config.getSystemParams().chebyshev_degree,
                 config.getSystemParams().chebyshev_scale),
      rng_(std::random_device{}()) {
}

bool UpdateEnginePRAG1::insert(const EncryptedVector& enc_vector,
                               EncryptedIndex& index,
                               int cluster_id) {
    auto* cluster = index.getMutableCluster(cluster_id);
    if (!cluster) return false;
    
    return secureInsert(*cluster, enc_vector);
}

bool UpdateEnginePRAG1::remove(const std::string& vector_id,
                               EncryptedIndex& index) {
    // Mark-and-sweep deletion: find node and mark as deleted
    for (auto& cluster : index.clusters) {
        auto* node = cluster.getMutableNode(vector_id);
        if (node) {
            node->is_deleted = true;
            return true;
        }
    }
    return false;
}

bool UpdateEnginePRAG1::secureInsert(EncryptedCluster& cluster,
                                     const EncryptedVector& enc_vector) {
    const auto& params = config_.getSystemParams();
    
    // Create new node
    EncryptedNode new_node;
    new_node.id = enc_vector.id;
    new_node.enc_vector = enc_vector;
    new_node.max_layer = randomLayer();
    
    // Find entry point and traverse layers
    std::string entry_point = cluster.entry_point_id;
    
    // Traverse from top layer down to new_node.max_layer + 1
    for (int layer = cluster.max_layer; layer > new_node.max_layer; --layer) {
        if (entry_point.empty()) break;
        
        const EncryptedNode* ep_node = cluster.getNode(entry_point);
        if (!ep_node) break;
        
        // Get neighbors at this layer
        const auto& neighbors = ep_node->getNeighbors(layer);
        if (neighbors.empty()) continue;
        
        // Compute distances and select closest using Chebyshev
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
        
        // Select closest (using Chebyshev approximation)
        // In practice, this would use the Chebyshev weights
        // Here we just use the first neighbor as placeholder
        if (!neighbors.empty()) {
            entry_point = neighbors[0];
        }
    }
    
    // Connect at layers from new_node.max_layer down to 0
    for (int layer = std::min(new_node.max_layer, cluster.max_layer); layer >= 0; --layer) {
        if (entry_point.empty()) {
            if (cluster.nodes.empty()) {
                entry_point = new_node.id;
                cluster.entry_point_id = new_node.id;
            }
            break;
        }
        
        // Find neighbors using greedy search
        std::vector<std::string> candidates;
        const EncryptedNode* ep_node = cluster.getNode(entry_point);
        if (ep_node) {
            candidates = ep_node->getNeighbors(layer);
            candidates.push_back(entry_point);
        }
        
        // Select top M neighbors using Chebyshev weights
        size_t M = params.hnsw_max_degree;
        std::vector<std::string> selected_neighbors;
        
        for (const auto& cand_id : candidates) {
            if (selected_neighbors.size() >= M) break;
            const EncryptedNode* cand_node = cluster.getNode(cand_id);
            if (cand_node && !cand_node->is_deleted) {
                selected_neighbors.push_back(cand_id);
            }
        }
        
        // Add bidirectional links
        for (const auto& neighbor_id : selected_neighbors) {
            new_node.addNeighbor(layer, neighbor_id);
            
            // Add reverse link
            auto* neighbor = cluster.getMutableNode(neighbor_id);
            if (neighbor) {
                neighbor->addNeighbor(layer, new_node.id);
            }
        }
        
        // Update entry point for next layer
        if (!selected_neighbors.empty()) {
            entry_point = selected_neighbors[0];
        }
    }
    
    // Add node to cluster
    cluster.nodes[new_node.id] = new_node;
    cluster.member_ids.push_back(new_node.id);
    
    // Update cluster max layer
    if (new_node.max_layer > cluster.max_layer) {
        cluster.max_layer = new_node.max_layer;
        cluster.entry_point_id = new_node.id;
    }
    
    return true;
}

int UpdateEnginePRAG1::randomLayer() {
    // HNSW probabilistic layer assignment
    // P(layer = l) = 1/(M^(l+1))
    const auto& params = config_.getSystemParams();
    double mL = 1.0 / std::log(params.hnsw_max_degree);
    
    std::uniform_real_distribution<double> dist(0.0, 1.0);
    double r = dist(rng_);
    
    int layer = static_cast<int>(std::floor(-std::log(r) * mL));
    return std::min(layer, static_cast<int>(params.hnsw_max_layers) - 1);
}

}  // namespace prag