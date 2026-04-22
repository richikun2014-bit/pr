/**
 * @file config.cpp
 * @brief Implementation of configuration module
 */

#include "common/config.hpp"
#include <iostream>
#include <sstream>

namespace prag {

bool Config::loadFromFile(const std::string& path) {
    std::ifstream file(path);
    if (!file.is_open()) {
        std::cerr << "Error: Cannot open config file: " << path << std::endl;
        return false;
    }
    
    std::string line;
    std::string section;
    
    while (std::getline(file, line)) {
        // Skip empty lines and comments
        if (line.empty() || line[0] == '#') continue;
        
        // Remove leading/trailing whitespace
        line.erase(0, line.find_first_not_of(" \t"));
        line.erase(line.find_last_not_of(" \t") + 1);
        
        // Check for section header
        if (line.front() == '[' && line.back() == ']') {
            section = line.substr(1, line.size() - 2);
            continue;
        }
        
        // Parse key=value
        size_t eq_pos = line.find('=');
        if (eq_pos == std::string::npos) continue;
        
        std::string key = line.substr(0, eq_pos);
        std::string value = line.substr(eq_pos + 1);
        
        // Trim whitespace
        key.erase(0, key.find_first_not_of(" \t"));
        key.erase(key.find_last_not_of(" \t") + 1);
        value.erase(0, value.find_first_not_of(" \t"));
        value.erase(value.find_last_not_of(" \t") + 1);
        
        // Parse based on section
        if (section == "mode") {
            if (key == "mode") {
                mode_ = (value == "PRAG_II" || value == "2") ? 
                        PRAGMode::PRAG_II : PRAGMode::PRAG_I;
            }
        } else if (section == "ckks") {
            if (key == "poly_modulus_degree") {
                ckks_params_.poly_modulus_degree = std::stoul(value);
            } else if (key == "scale_bits") {
                ckks_params_.scale = std::pow(2.0, std::stod(value));
            } else if (key == "security_level") {
                ckks_params_.security_level = std::stoul(value);
            }
        } else if (section == "system") {
            if (key == "n_clusters") {
                system_params_.n_clusters = std::stoul(value);
            } else if (key == "kmeans_iterations") {
                system_params_.kmeans_iterations = std::stoul(value);
            } else if (key == "chebyshev_degree") {
                system_params_.chebyshev_degree = std::stoul(value);
            } else if (key == "chebyshev_scale") {
                system_params_.chebyshev_scale = std::stod(value);
            } else if (key == "top_k") {
                system_params_.top_k = std::stoul(value);
            } else if (key == "n_probe") {
                system_params_.n_probe = std::stoul(value);
            } else if (key == "hnsw_max_degree") {
                system_params_.hnsw_max_degree = std::stoul(value);
            } else if (key == "hnsw_max_layers") {
                system_params_.hnsw_max_layers = std::stoul(value);
            } else if (key == "hnsw_ef_construction") {
                system_params_.hnsw_ef_construction = std::stoul(value);
            } else if (key == "hnsw_ef_search") {
                system_params_.hnsw_ef_search = std::stoul(value);
            } else if (key == "obfuscation_rate") {
                system_params_.obfuscation_rate = std::stod(value);
            } else if (key == "reencryption_epoch") {
                system_params_.reencryption_epoch = std::stoul(value);
            }
        }
    }
    
    return true;
}

bool Config::saveToFile(const std::string& path) const {
    std::ofstream file(path);
    if (!file.is_open()) {
        std::cerr << "Error: Cannot create config file: " << path << std::endl;
        return false;
    }
    
    file << "# PRAG Configuration File\n";
    file << "# Generated automatically\n\n";
    
    file << "[mode]\n";
    file << "mode = " << getModeName() << "\n\n";
    
    file << "[ckks]\n";
    file << "poly_modulus_degree = " << ckks_params_.poly_modulus_degree << "\n";
    file << "scale_bits = " << std::log2(ckks_params_.scale) << "\n";
    file << "security_level = " << ckks_params_.security_level << "\n\n";
    
    file << "[system]\n";
    file << "n_clusters = " << system_params_.n_clusters << "\n";
    file << "kmeans_iterations = " << system_params_.kmeans_iterations << "\n";
    file << "chebyshev_degree = " << system_params_.chebyshev_degree << "\n";
    file << "chebyshev_scale = " << system_params_.chebyshev_scale << "\n";
    file << "top_k = " << system_params_.top_k << "\n";
    file << "n_probe = " << system_params_.n_probe << "\n";
    file << "hnsw_max_degree = " << system_params_.hnsw_max_degree << "\n";
    file << "hnsw_max_layers = " << system_params_.hnsw_max_layers << "\n";
    file << "hnsw_ef_construction = " << system_params_.hnsw_ef_construction << "\n";
    file << "hnsw_ef_search = " << system_params_.hnsw_ef_search << "\n";
    file << "obfuscation_rate = " << system_params_.obfuscation_rate << "\n";
    file << "reencryption_epoch = " << system_params_.reencryption_epoch << "\n";
    
    return true;
}

}  // namespace prag