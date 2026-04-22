/**
 * @file main_server.cpp
 * @brief PRAG Server Main Entry Point
 * 
 * This is the main executable for the PRAG server. It handles:
 * - Loading encrypted index
 * - Performing homomorphic retrieval
 * - Index updates
 * - Communication with clients
 */

#include <iostream>
#include <vector>
#include <string>
#include <memory>

#include "common/config.hpp"
#include "common/types.hpp"
#include "server/homomorphic_ops.hpp"
#include "server/retrieval_prag1.hpp"
#include "server/retrieval_prag2.hpp"
#include "server/update_prag1.hpp"
#include "server/update_prag2.hpp"
#include "common/mode_switch.hpp"

using namespace prag;

void printUsage(const char* prog) {
    std::cout << "Usage: " << prog << " [options]\n"
              << "Options:\n"
              << "  --mode <1|2>       Operation mode (1=PRAG-I, 2=PRAG-II)\n"
              << "  --load-index <dir> Load encrypted index from directory\n"
              << "  --port <num>       Server port (default: 8080)\n"
              << "  --config <file>    Load configuration from file\n"
              << "  --help             Show this help\n";
}

int main(int argc, char* argv[]) {
    std::cout << "========================================\n";
    std::cout << "PRAG Server - Privacy-Preserving RAG\n";
    std::cout << "========================================\n\n";
    
    // Default configuration
    Config config(PRAGMode::PRAG_I);
    std::string index_dir = "./index";
    int port = 8080;
    
    // Parse command line arguments
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        
        if (arg == "--help") {
            printUsage(argv[0]);
            return 0;
        } else if (arg == "--mode" && i + 1 < argc) {
            int mode = std::stoi(argv[++i]);
            config.setMode(mode == 2 ? PRAGMode::PRAG_II : PRAGMode::PRAG_I);
        } else if (arg == "--config" && i + 1 < argc) {
            config.loadFromFile(argv[++i]);
        } else if (arg == "--load-index" && i + 1 < argc) {
            index_dir = argv[++i];
            std::cout << "Loading encrypted index from " << index_dir << "\n";
            // TODO: Load encrypted index
        } else if (arg == "--port" && i + 1 < argc) {
            port = std::stoi(argv[++i]);
        }
    }
    
    std::cout << "\nServer Configuration:\n";
    std::cout << "  Mode: " << config.getModeName() << "\n";
    std::cout << "  Port: " << port << "\n";
    std::cout << "  Poly modulus degree: " << config.getCKKSParams().poly_modulus_degree << "\n";
    std::cout << "  Clusters: " << config.getSystemParams().n_clusters << "\n";
    std::cout << "  Top-k: " << config.getSystemParams().top_k << "\n";
    std::cout << "  Obfuscation rate: " << config.getSystemParams().obfuscation_rate << "\n";
    
    // Initialize mode switch manager
    ModeSwitch mode_switch(config);
    
    std::cout << "\nServer ready. Waiting for requests...\n";
    std::cout << "(In production, this would start a network server)\n";
    
    // TODO: Implement network server
    // - Accept client connections
    // - Receive encrypted queries
    // - Perform retrieval using appropriate mode
    // - Return encrypted results
    
    // Demo: Show mode switching
    std::cout << "\n--- Mode Switching Demo ---\n";
    std::cout << "Current mode: " << mode_switch.getModeName() << "\n";
    
    mode_switch.setMode(PRAGMode::PRAG_II);
    std::cout << "Switched to: " << mode_switch.getModeName() << "\n";
    
    mode_switch.setMode(PRAGMode::PRAG_I);
    std::cout << "Switched back to: " << mode_switch.getModeName() << "\n";
    
    std::cout << "\nStatistics:\n" << mode_switch.getStats() << "\n";
    
    return 0;
}