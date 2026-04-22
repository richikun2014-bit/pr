/**
 * @file update_prag2.hpp
 * @brief PRAG-II update engine (interactive with client assistance)
 */

#ifndef PRAG_SERVER_UPDATE_PRAG2_HPP
#define PRAG_SERVER_UPDATE_PRAG2_HPP

#include "server/update_engine.hpp"
#include "server/homomorphic_ops.hpp"
#include "server/retrieval_prag2.hpp"
#include <random>

namespace prag {

/**
 * @class UpdateEnginePRAG2
 * @brief PRAG-II: Interactive update with client-assisted comparison
 */
class UpdateEnginePRAG2 : public UpdateEngine {
public:
    UpdateEnginePRAG2(const Config& config,
                      std::shared_ptr<HomomorphicOps> homo_ops,
                      ClientCompareCallback compare_callback);
    
    bool insert(const EncryptedVector& enc_vector,
                EncryptedIndex& index,
                int cluster_id) override;
    
    bool remove(const std::string& vector_id,
                EncryptedIndex& index) override;
    
    const Config& getConfig() const override { return config_; }

private:
    Config config_;
    std::shared_ptr<HomomorphicOps> homo_ops_;
    ClientCompareCallback compare_callback_;
    std::mt19937 rng_;
    
    bool interactiveInsert(EncryptedCluster& cluster,
                           const EncryptedVector& enc_vector);
    
    int randomLayer();
};

}  // namespace prag

#endif  // PRAG_SERVER_UPDATE_PRAG2_HPP