/**
 * @file main_client.cpp
 * @brief PRAG Client Main Entry Point
 * 
 * This is the main executable for the PRAG client. It handles:
 * - Key generation and management
 * - Vector encryption
 * - Query processing
 * - Result decryption and reranking
 * - Communication with the server
 */

#include <iostream>
#include <vector>
#include <string>
#include <memory>
#include <chrono>

#include "common/config.hpp"
#include "common/types.hpp"
#include "client/crypto_utils.hpp"

using namespace prag;

void printUsage(const char* prog) {
    std::cout << "Usage: " << prog << " [options]\n"
              << "Options:\n"
              << "  --mode <1|2>       Operation mode (1=PRAG-I, 2=PRAG-II)\n"
              << "  --gen-keys         Generate new keys\n"
              << "  --encrypt <file>   Encrypt vectors from file\n"
              << "  --query <vector>   Search with query vector\n"
              << "  --config <file>    Load configuration from file\n"
              << "  --help             Show this help\n";
}

int main(int argc, char* argv[]) {
    std::cout << "========================================\n";
    std::cout << "PRAG Client - Privacy-Preserving RAG\n";
    std::cout << "========================================\n\n";
    
    // Default configuration
    Config config(PRAGMode::PRAG_I);
    std::string key_dir = "./keys";
    std::string data_dir = "./data";
    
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
        } else if (arg == "--gen-keys") {
            // Generate keys
            std::cout << "Generating CKKS keys...\n";
            CryptoUtils crypto(config.getCKKSParams());
            crypto.generateKeys();
            
            if (crypto.saveKeys(key_dir)) {
                std::cout << "Keys saved to " << key_dir << "\n";
            } else {
                std::cerr << "Failed to save keys\n";
                return 1;
            }
        } else if (arg == "--encrypt" && i + 1 < argc) {
            std::string input_file = argv[++i];
            std::cout << "Encrypting vectors from " << input_file << "\n";
            
            // Load keys
            CryptoUtils crypto(config.getCKKSParams());
            if (!crypto.loadKeys(key_dir)) {
                std::cerr << "Failed to load keys from " << key_dir << "\n";
                return 1;
            }
            
            // TODO: Load vectors from file and encrypt
            // For demonstration, create a sample vector
            Vector sample_vec;
            sample_vec.id = "doc_001";
            sample_vec.data = {0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8};
            
            auto enc_vec = crypto.encrypt(sample_vec);
            std::cout << "Encrypted vector: " << enc_vec.id 
                      << " (dim=" << enc_vec.dimension << ")\n";
            
            // Save encrypted vector
            crypto.saveEncryptedVector(enc_vec, data_dir + "/enc_" + sample_vec.id + ".bin");
        } else if (arg == "--query" && i + 1 < argc) {
            std::string query_str = argv[++i];
            std::cout << "Processing query: " << query_str << "\n";
            std::cout << "Mode: " << config.getModeName() << "\n";
            
            // TODO: Implement query processing
            // 1. Embed query (using pre-generated vectors for now)
            // 2. Encrypt query
            // 3. Send to server
            // 4. Receive and decrypt results
            // 5. Rerank and output
        }
    }
    
    // If no arguments, show usage
    if (argc == 1) {
        printUsage(argv[0]);
        std::cout << "\nCurrent configuration:\n";
        std::cout << "  Mode: " << config.getModeName() << "\n";
        std::cout << "  Poly modulus degree: " << config.getCKKSParams().poly_modulus_degree << "\n";
        std::cout << "  Security level: " << config.getCKKSParams().security_level << " bits\n";
        std::cout << "  Clusters: " << config.getSystemParams().n_clusters << "\n";
        std::cout << "  Top-k: " << config.getSystemParams().top_k << "\n";
    }
    
    return 0;
}