/**
 * @file types.hpp
 * @brief Core data type definitions for PRAG system
 * 
 * This file defines the fundamental data structures used throughout
 * the PRAG system, including encrypted vectors, HNSW nodes, clusters,
 * and search results.
 */

#ifndef PRAG_COMMON_TYPES_HPP
#define PRAG_COMMON_TYPES_HPP

#include <string>
#include <vector>
#include <map>
#include <memory>
#include <seal/seal.h>

namespace prag {

/**
 * @struct Vector
 * @brief Plaintext vector with identifier
 */
struct Vector {
    std::string id;              ///< Vector identifier
    std::vector<double> data;    ///< Vector components
    
    /**
     * @brief Get dimension of the vector
     * @return Dimension
     */
    size_t dimension() const { return data.size(); }
};

/**
 * @struct EncryptedVector
 * @brief CKKS encrypted vector with identifier
 * 
 * Represents a vector encrypted under CKKS scheme, supporting
 * homomorphic operations such as addition, multiplication, and
 * inner product computation.
 */
struct EncryptedVector {
    seal::Ciphertext ciphertext;  ///< CKKS ciphertext
    std::string id;                ///< Vector identifier
    size_t dimension;              ///< Original plaintext dimension
    
    /**
     * @brief Default constructor
     */
    EncryptedVector() : dimension(0) {}
    
    /**
     * @brief Constructor with components
     * @param ct Ciphertext
     * @param vector_id Identifier
     * @param dim Dimension
     */
    EncryptedVector(const seal::Ciphertext& ct, 
                    const std::string& vector_id,
                    size_t dim)
        : ciphertext(ct), id(vector_id), dimension(dim) {}
};

/**
 * @struct EncryptedNode
 * @brief Node in encrypted HNSW graph
 * 
 * Each node contains an encrypted vector and maintains neighbor
 * connections at each layer of the HNSW hierarchy.
 */
struct EncryptedNode {
    std::string id;                              ///< Node identifier
    EncryptedVector enc_vector;                  ///< Encrypted vector
    int max_layer;                               ///< Maximum layer for this node
    std::map<int, std::vector<std::string>> neighbors;  ///< Layer -> neighbor IDs
    bool is_deleted = false;                     ///< Deletion flag (mark-and-sweep)
    
    /**
     * @brief Default constructor
     */
    EncryptedNode() : max_layer(-1) {}
    
    /**
     * @brief Get neighbors at a specific layer
     * @param layer Layer index
     * @return Vector of neighbor IDs
     */
    const std::vector<std::string>& getNeighbors(int layer) const {
        static const std::vector<std::string> empty;
        auto it = neighbors.find(layer);
        return (it != neighbors.end()) ? it->second : empty;
    }
    
    /**
     * @brief Add neighbor at a specific layer
     * @param layer Layer index
     * @param neighbor_id Neighbor node ID
     */
    void addNeighbor(int layer, const std::string& neighbor_id) {
        neighbors[layer].push_back(neighbor_id);
    }
};

/**
 * @struct EncryptedCluster
 * @brief Encrypted cluster with HNSW index
 * 
 * Each cluster contains an encrypted centroid and an encrypted
 * HNSW graph for efficient approximate nearest neighbor search
 * within the cluster.
 */
struct EncryptedCluster {
    int cluster_id;                              ///< Cluster identifier
    EncryptedVector enc_centroid;                ///< Encrypted centroid
    std::map<std::string, EncryptedNode> nodes;  ///< Node ID -> Node
    std::vector<std::string> member_ids;         ///< Member vector IDs
    std::string entry_point_id;                  ///< Entry point for HNSW search
    int max_layer = 0;                           ///< Maximum layer in this cluster
    
    /**
     * @brief Get number of nodes in cluster
     * @return Number of nodes
     */
    size_t size() const { return nodes.size(); }
    
    /**
     * @brief Check if node exists
     * @param node_id Node identifier
     * @return true if node exists
     */
    bool hasNode(const std::string& node_id) const {
        return nodes.find(node_id) != nodes.end();
    }
    
    /**
     * @brief Get node by ID
     * @param node_id Node identifier
     * @return Pointer to node, nullptr if not found
     */
    const EncryptedNode* getNode(const std::string& node_id) const {
        auto it = nodes.find(node_id);
        return (it != nodes.end()) ? &(it->second) : nullptr;
    }
    
    /**
     * @brief Get mutable node by ID
     * @param node_id Node identifier
     * @return Pointer to node, nullptr if not found
     */
    EncryptedNode* getMutableNode(const std::string& node_id) {
        auto it = nodes.find(node_id);
        return (it != nodes.end()) ? &(it->second) : nullptr;
    }
};

/**
 * @struct SearchResult
 * @brief Single search result with encrypted score
 */
struct SearchResult {
    std::string doc_id;            ///< Document/vector identifier
    seal::Ciphertext enc_score;    ///< Encrypted similarity score
    int cluster_id;                ///< Source cluster ID
    double decrypted_score = 0.0;  ///< Decrypted score (after client decryption)
    size_t rank = 0;               ///< Rank position after reranking
    
    /**
     * @brief Comparison for sorting by decrypted score (descending)
     */
    bool operator<(const SearchResult& other) const {
        return decrypted_score > other.decrypted_score;  // Higher score = better
    }
};

/**
 * @struct ClusterMetadata
 * @brief Plaintext cluster metadata for client-side routing
 * 
 * This metadata is decrypted from encrypted centroids and used
 * by the client to select relevant clusters without revealing
 * query content to the server.
 */
struct ClusterMetadata {
    int cluster_id;              ///< Cluster identifier
    std::vector<double> centroid;  ///< Decrypted centroid
    std::string semantic_label;    ///< Optional semantic label
    size_t member_count;           ///< Number of members
    
    /**
     * @brief Compute similarity to a query vector
     * @param query Query vector
     * @return Cosine similarity
     */
    double similarity(const std::vector<double>& query) const;
};

/**
 * @struct EncryptedIndex
 * @brief Complete encrypted index structure
 * 
 * Contains all clusters with their HNSW graphs and provides
 * serialization support for storage and transmission.
 */
struct EncryptedIndex {
    std::vector<EncryptedCluster> clusters;  ///< All clusters
    size_t total_vectors;                     ///< Total number of vectors
    size_t dimension;                         ///< Vector dimension
    
    /**
     * @brief Get cluster by ID
     * @param cluster_id Cluster identifier
     * @return Pointer to cluster, nullptr if not found
     */
    const EncryptedCluster* getCluster(int cluster_id) const {
        for (const auto& cluster : clusters) {
            if (cluster.cluster_id == cluster_id) {
                return &cluster;
            }
        }
        return nullptr;
    }
    
    /**
     * @brief Get mutable cluster by ID
     * @param cluster_id Cluster identifier
     * @return Pointer to cluster, nullptr if not found
     */
    EncryptedCluster* getMutableCluster(int cluster_id) {
        for (auto& cluster : clusters) {
            if (cluster.cluster_id == cluster_id) {
                return &cluster;
            }
        }
        return nullptr;
    }
};

/**
 * @struct Keys
 * @brief Container for all cryptographic keys
 */
struct Keys {
    seal::PublicKey public_key;        ///< Public key for encryption
    seal::SecretKey secret_key;        ///< Secret key for decryption
    seal::RelinKeys relin_keys;        ///< Relinearization keys
    seal::GaloisKeys galois_keys;      ///< Galois keys for rotation
    
    /**
     * @brief Save all keys to directory
     * @param dir Directory path
     * @return true on success
     */
    bool save(const std::string& dir) const;
    
    /**
     * @brief Load all keys from directory
     * @param dir Directory path
     * @return true on success
     */
    bool load(const std::string& dir);
};

}  // namespace prag

#endif  // PRAG_COMMON_TYPES_HPP