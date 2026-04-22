/**
 * @file retrieval_engine.hpp
 * @brief Base class for encrypted retrieval engines
 */

#ifndef PRAG_SERVER_RETRIEVAL_ENGINE_HPP
#define PRAG_SERVER_RETRIEVAL_ENGINE_HPP

#include <vector>
#include <memory>
#include <seal/seal.h>
#include "common/config.hpp"
#include "common/types.hpp"

namespace prag {

/**
 * @class RetrievalEngine
 * @brief Abstract base class for encrypted retrieval
 * 
 * This provides the interface for both PRAG-I and PRAG-II retrieval modes.
 */
class RetrievalEngine {
public:
    virtual ~RetrievalEngine() = default;
    
    /**
     * @brief Search for top-k similar vectors
     * @param enc_query Encrypted query vector
     * @param index Encrypted index
     * @param cluster_ids IDs of clusters to search (selected by client)
     * @param top_k Number of results to return
     * @return Vector of search results
     */
    virtual std::vector<SearchResult> search(
        const seal::Ciphertext& enc_query,
        const EncryptedIndex& index,
        const std::vector<int>& cluster_ids,
        size_t top_k) = 0;
    
    /**
     * @brief Search within a single cluster
     * @param enc_query Encrypted query vector
     * @param cluster Encrypted cluster with HNSW
     * @param top_k Number of results
     * @return Search results
     */
    virtual std::vector<SearchResult> searchCluster(
        const seal::Ciphertext& enc_query,
        const EncryptedCluster& cluster,
        size_t top_k) = 0;
    
    /**
     * @brief Get the configuration
     * @return Configuration reference
     */
    virtual const Config& getConfig() const = 0;
};

}  // namespace prag

#endif  // PRAG_SERVER_RETRIEVAL_ENGINE_HPP