/**
 * @file mode_switch.hpp
 * @brief Mode switching manager for PRAG-I and PRAG-II
 * 
 * This module provides runtime mode switching between PRAG-I and PRAG-II
 * without requiring index reconstruction. Both modes share the same
 * encrypted data and index structure.
 */

#ifndef PRAG_COMMON_MODE_SWITCH_HPP
#define PRAG_COMMON_MODE_SWITCH_HPP

#include <memory>
#include <functional>
#include "config.hpp"
#include "types.hpp"

namespace prag {

// Forward declarations
class RetrievalEngine;
class RetrievalEnginePRAG1;
class RetrievalEnginePRAG2;
class UpdateEngine;
class UpdateEnginePRAG1;
class UpdateEnginePRAG2;
class HomomorphicOps;

// Callback types used for interactive PRAG-II (mirrors retrieval_prag2.hpp)
using ClientCompareCallback = std::function<size_t(const std::vector<seal::Ciphertext>&)>;
using ClientTopKCallback = std::function<std::vector<size_t>(const std::vector<seal::Ciphertext>&, size_t)>;

/**
 * @class ModeSwitch
 * @brief Runtime mode switching manager
 * 
 * This class manages the switching between PRAG-I and PRAG-II modes.
 * Key features:
 * - No re-encryption required when switching modes
 * - No index reconstruction required
 * - Shared encrypted data between modes
 * - Lazy initialization of mode-specific engines
 * 
 * From the paper:
 * "The two modes achieve recall rates of 72.45% and 74.45%, respectively,
 * while sharing the same encrypted corpus and index and enabling on-demand
 * switching without re-encrypting data or rebuilding indices."
 */
class ModeSwitch {
public:
    /**
     * @brief Constructor with configuration
     * @param config Configuration object
     */
    explicit ModeSwitch(const Config& config);
    
    /**
     * @brief Destructor
     */
    ~ModeSwitch();
    
    /**
     * @brief Switch to a different mode
     * @param mode Target mode (PRAG_I or PRAG_II)
     * 
     * This operation is O(1) - it only updates the mode flag and
     * clears cached engine instances. The actual engines are
     * created lazily on first use.
     */
    void setMode(PRAGMode mode);
    
    /**
     * @brief Get current mode
     * @return Current operation mode
     */
    PRAGMode getMode() const { return config_.getMode(); }
    
    /**
     * @brief Check if currently in PRAG-I mode
     * @return true if PRAG-I mode
     */
    bool isPRAG1() const { return config_.isPRAG1(); }
    
    /**
     * @brief Check if currently in PRAG-II mode
     * @return true if PRAG-II mode
     */
    bool isPRAG2() const { return config_.isPRAG2(); }
    
    /**
     * @brief Get retrieval engine for current mode
     * @return Reference to retrieval engine
     * 
     * The engine is created lazily on first call after mode switch.
     */
    std::shared_ptr<RetrievalEngine> getRetrievalEngine();
    
    /**
     * @brief Get update engine for current mode
     * @return Reference to update engine
     * 
     * The engine is created lazily on first call after mode switch.
     */
    std::shared_ptr<UpdateEngine> getUpdateEngine();
    
    /**
     * @brief Get configuration
     * @return Reference to configuration
     */
    const Config& getConfig() const { return config_; }
    
    /**
     * @brief Get mutable configuration
     * @return Reference to configuration
     */
    Config& getMutableConfig() { return config_; }
    
    /**
     * @brief Get mode name as string
     * @return "PRAG-I" or "PRAG-II"
     */
    std::string getModeName() const { return config_.getModeName(); }
    
    /**
     * @brief Get statistics for current mode
     * @return Statistics string
     */
    std::string getStats() const;

    /**
     * @brief Inject HomomorphicOps instance used by engines
     */
    void setHomomorphicOps(std::shared_ptr<HomomorphicOps> homo_ops);

    /**
     * @brief Set client callbacks used by PRAG-II engines
     */
    void setClientCompareCallback(ClientCompareCallback cb);
    void setClientTopKCallback(ClientTopKCallback cb);

private:
    Config config_;  ///< Configuration
    
    // Cached engine instances (lazy initialization)
    std::shared_ptr<RetrievalEngine> retrieval_engine_;  ///< Cached retrieval engine
    std::shared_ptr<UpdateEngine> update_engine_;        ///< Cached update engine
    
    // Mode-specific engines (kept for fast switching)
    std::shared_ptr<RetrievalEnginePRAG1> retrieval_prag1_;
    std::shared_ptr<RetrievalEnginePRAG2> retrieval_prag2_;
    std::shared_ptr<UpdateEnginePRAG1> update_prag1_;
    std::shared_ptr<UpdateEnginePRAG2> update_prag2_;
    std::shared_ptr<HomomorphicOps> homo_ops_;  ///< Injected homomorphic ops
    ClientCompareCallback compare_callback_ = nullptr;
    ClientTopKCallback topk_callback_ = nullptr;
    
    // Statistics
    size_t retrieval_count_ = 0;   ///< Number of retrievals
    size_t update_count_ = 0;      ///< Number of updates
    double total_latency_ = 0.0;   ///< Total latency in seconds
    
    /**
     * @brief Initialize engines for current mode
     */
    void initializeEngines();
    
    /**
     * @brief Clear cached engines (called on mode switch)
     */
    void clearCache();
};

/**
 * @class ModeGuard
 * @brief RAII guard for temporary mode switching
 * 
 * Usage:
 * {
 *     ModeGuard guard(mode_switch, PRAGMode::PRAG_II);
 *     // ... operations in PRAG-II mode ...
 * }  // Automatically restores previous mode
 */
class ModeGuard {
public:
    /**
     * @brief Constructor - switches to new mode
     * @param mode_switch ModeSwitch manager
     * @param temp_mode Temporary mode to use
     */
    ModeGuard(ModeSwitch& mode_switch, PRAGMode temp_mode)
        : mode_switch_(mode_switch), 
          original_mode_(mode_switch.getMode()) {
        mode_switch_.setMode(temp_mode);
    }
    
    /**
     * @brief Destructor - restores original mode
     */
    ~ModeGuard() {
        mode_switch_.setMode(original_mode_);
    }
    
    // Non-copyable
    ModeGuard(const ModeGuard&) = delete;
    ModeGuard& operator=(const ModeGuard&) = delete;

private:
    ModeSwitch& mode_switch_;
    PRAGMode original_mode_;
};

}  // namespace prag

#endif  // PRAG_COMMON_MODE_SWITCH_HPP