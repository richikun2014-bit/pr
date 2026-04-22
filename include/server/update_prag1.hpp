/**
 * @file update_prag1.hpp
 * @brief PRAG-I update engine (non-interactive with Chebyshev approximation)
 */

#ifndef PRAG_SERVER_UPDATE_PRAG1_HPP
#define PRAG_SERVER_UPDATE_PRAG1_HPP

#include "server/update_engine.hpp"
#include "server/homomorphic_ops.hpp"
#include "common/chebyshev.hpp"
#include <random>

namespace prag {

/**
 * @class UpdateEnginePRAG1
 * @brief PRAG-I: Non-interactive update with Chebyshev approximation
 */
class UpdateEnginePRAG1 : public UpdateEngine {
public:
    UpdateEnginePRAG1(const Config& config,
                      std::shared_ptr<HomomorphicOps> homo_ops);
    
    bool insert(const EncryptedVector& enc_vector,
                EncryptedIndex& index,
                int cluster_id) override;
    
    bool remove(const std::string& vector_id,
                EncryptedIndex& index) override;
    
    const Config& getConfig() const override { return config_; }

private:
    Config config_;
    std::shared_ptr<HomomorphicOps> homo_ops_;
    ChebyshevApproximator chebyshev_;
    std::mt19937 rng_;
    
    /**
     * @brief Secure insert into HNSW graph
     */
    bool secureInsert(EncryptedCluster& cluster,
                      const EncryptedVector& enc_vector);
    
    /**
     * @brief Get random layer for new node
     */
    int randomLayer();
};

}  // namespace prag

#endif  // PRAG_SERVER_UPDATE_PRAG1_HPP