/**
 * @file update_engine.hpp
 * @brief Base class for encrypted index update operations
 */

#ifndef PRAG_SERVER_UPDATE_ENGINE_HPP
#define PRAG_SERVER_UPDATE_ENGINE_HPP

#include <seal/seal.h>
#include "common/config.hpp"
#include "common/types.hpp"

namespace prag {

/**
 * @class UpdateEngine
 * @brief Abstract base class for encrypted index updates
 */
class UpdateEngine {
public:
    virtual ~UpdateEngine() = default;
    
    /**
     * @brief Insert a new encrypted vector into the index
     * @param enc_vector Encrypted vector to insert
     * @param index Encrypted index to update
     * @param cluster_id Target cluster ID
     * @return true on success
     */
    virtual bool insert(const EncryptedVector& enc_vector,
                        EncryptedIndex& index,
                        int cluster_id) = 0;
    
    /**
     * @brief Delete a vector from the index (mark-and-sweep)
     * @param vector_id Vector ID to delete
     * @param index Encrypted index to update
     * @return true on success
     */
    virtual bool remove(const std::string& vector_id,
                        EncryptedIndex& index) = 0;
    
    /**
     * @brief Get the configuration
     */
    virtual const Config& getConfig() const = 0;
};

}  // namespace prag

#endif  // PRAG_SERVER_UPDATE_ENGINE_HPP