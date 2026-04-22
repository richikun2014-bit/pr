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
#include "server/homomorphic_ops.hpp"
#include "common/chebyshev.hpp"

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
    if (!homo_ops_) {
        throw std::runtime_error("HomomorphicOps not set on ModeSwitch");
    }

    // Determine supported multiplicative depth from HE context
    size_t supported_depth = homo_ops_->maxMultiplicativeDepth();

    // Determine required depth for configured Chebyshev degree
    auto sys_params = config_.getSystemParams();
    size_t requested_degree = sys_params.chebyshev_degree;
    size_t required_depth = ChebyshevApproximator::estimateMultiplicativeDepth(requested_degree);

    if (supported_depth < required_depth) {
        // Lower degree until it fits the supported depth (prioritize lowering precision)
        size_t new_degree = requested_degree;
        while (new_degree > 1 && ChebyshevApproximator::estimateMultiplicativeDepth(new_degree) > supported_depth) {
            --new_degree;
        }

        std::cout << "[ModeSwitch] HE depth insufficient (supported=" << supported_depth
                  << ", required=" << required_depth << "). Lowering Chebyshev degree from "
                  << requested_degree << " to " << new_degree << " to stay server-side.\n";

        sys_params.chebyshev_degree = new_degree;
        config_.setSystemParams(sys_params);
    }

    // If user requested PRAG-II but no client callbacks were provided, fall back to PRAG-I
    if (config_.isPRAG2() && (!compare_callback_ || !topk_callback_)) {
        std::cout << "[ModeSwitch] PRAG-II requested but no client callbacks set; falling back to PRAG-I (no interactive fallback allowed).\n";
        config_.setMode(PRAGMode::PRAG_I);
    }

    // Create engines for current mode
    if (config_.isPRAG1()) {
        if (!retrieval_prag1_) {
            retrieval_prag1_ = std::make_shared<RetrievalEnginePRAG1>(config_, homo_ops_);
        }
        if (!update_prag1_) {
            update_prag1_ = std::make_shared<UpdateEnginePRAG1>(config_, homo_ops_);
        }
        retrieval_engine_ = retrieval_prag1_;
        update_engine_ = update_prag1_;
    } else {
        if (!retrieval_prag2_) {
            retrieval_prag2_ = std::make_shared<RetrievalEnginePRAG2>(config_, homo_ops_, compare_callback_, topk_callback_);
        }
        if (!update_prag2_) {
            update_prag2_ = std::make_shared<UpdateEnginePRAG2>(config_, homo_ops_, compare_callback_);
        }
        retrieval_engine_ = retrieval_prag2_;
        update_engine_ = update_prag2_;
    }
}

void ModeSwitch::setHomomorphicOps(std::shared_ptr<HomomorphicOps> homo_ops) {
    homo_ops_ = homo_ops;
    clearCache();
}

void ModeSwitch::setClientCompareCallback(ClientCompareCallback cb) {
    compare_callback_ = cb;
    clearCache();
}

void ModeSwitch::setClientTopKCallback(ClientTopKCallback cb) {
    topk_callback_ = cb;
    clearCache();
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