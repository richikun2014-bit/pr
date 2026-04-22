/**
 * @file mode_switch.cpp
 * @brief Implementation of mode switching manager
 */

#include "common/mode_switch.hpp"
#include "server/retrieval_prag1.hpp"
#include "server/retrieval_prag2.hpp"
#include "server/update_prag1.hpp"
#include "server/update_prag2.hpp"
#include <sstream>
#include <iomanip>

namespace prag {

ModeSwitch::ModeSwitch(const Config& config)
    : config_(config) {
    // Engines will be created lazily on first use
}

ModeSwitch::~ModeSwitch() = default;

void ModeSwitch::setMode(PRAGMode mode) {
    if (config_.getMode() != mode) {
        config_.setMode(mode);
        clearCache();
    }
}

void ModeSwitch::clearCache() {
    retrieval_engine_.reset();
    update_engine_.reset();
}

void ModeSwitch::initializeEngines() {
    if (config_.isPRAG1()) {
        if (!retrieval_prag1_) {
            retrieval_prag1_ = std::make_shared<RetrievalEnginePRAG1>(config_);
        }
        if (!update_prag1_) {
            update_prag1_ = std::make_shared<UpdateEnginePRAG1>(config_);
        }
        retrieval_engine_ = retrieval_prag1_;
        update_engine_ = update_prag1_;
    } else {
        if (!retrieval_prag2_) {
            retrieval_prag2_ = std::make_shared<RetrievalEnginePRAG2>(config_);
        }
        if (!update_prag2_) {
            update_prag2_ = std::make_shared<UpdateEnginePRAG2>(config_);
        }
        retrieval_engine_ = retrieval_prag2_;
        update_engine_ = update_prag2_;
    }
}

std::shared_ptr<RetrievalEngine> ModeSwitch::getRetrievalEngine() {
    if (!retrieval_engine_) {
        initializeEngines();
    }
    return retrieval_engine_;
}

std::shared_ptr<UpdateEngine> ModeSwitch::getUpdateEngine() {
    if (!update_engine_) {
        initializeEngines();
    }
    return update_engine_;
}

std::string ModeSwitch::getStats() const {
    std::ostringstream oss;
    oss << "Mode: " << config_.getModeName() << "\n";
    oss << "Retrievals: " << retrieval_count_ << "\n";
    oss << "Updates: " << update_count_ << "\n";
    if (retrieval_count_ > 0) {
        oss << "Avg latency: " << std::fixed << std::setprecision(3)
            << (total_latency_ / retrieval_count_) << "s\n";
    }
    return oss.str();
}

}  // namespace prag