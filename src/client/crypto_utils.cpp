/**
 * @file crypto_utils.cpp
 * @brief Implementation of CKKS cryptographic utilities
 */

#include "client/crypto_utils.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>

namespace prag {

namespace fs = std::filesystem;

CryptoUtils::CryptoUtils(const CKKSParams& params)
    : params_(params) {
    // Initialize SEAL encryption parameters for CKKS scheme
    enc_params_ = seal::EncryptionParameters(seal::scheme_type::ckks);
    
    // Set polynomial modulus degree
    enc_params_.set_poly_modulus_degree(params_.poly_modulus_degree);
    
    // Set coefficient modulus chain
    enc_params_.set_coeff_modulus(
        seal::CoeffModulus::Create(params_.poly_modulus_degree, 
                                   params_.coeff_modulus_bits));
    
    // Create SEAL context
    context_ = std::make_shared<seal::SEALContext>(enc_params_);

    // Initialize encoder
    encoder_ = std::make_unique<seal::CKKSEncoder>(*context_);

    // Get slot count
    slot_count_ = encoder_->slot_count();

    // Initialize evaluator (context-only)
    evaluator_ = std::make_unique<seal::Evaluator>(*context_);
    
    std::cout << "CryptoUtils initialized with " << slot_count_ 
              << " slots, poly_degree=" << params_.poly_modulus_degree << std::endl;
}

CryptoUtils::~CryptoUtils() = default;

void CryptoUtils::generateKeys() {
    // Generate keys
    seal::KeyGenerator keygen(*context_);

    secret_key_ = keygen.secret_key();
    keygen.create_public_key(public_key_);

    // Generate relinearization keys
    keygen.create_relin_keys(relin_keys_);

    // Generate Galois keys for rotation operations
    keygen.create_galois_keys(galois_keys_);

    // Initialize encryptor and decryptor
    encryptor_ = std::make_unique<seal::Encryptor>(*context_, public_key_);
    decryptor_ = std::make_unique<seal::Decryptor>(*context_, secret_key_);

    std::cout << "Keys generated successfully" << std::endl;
}

void CryptoUtils::reinitContext(const CKKSParams& params) {
    // Update params and recreate context/encoder/evaluator
    params_ = params;

    enc_params_ = seal::EncryptionParameters(seal::scheme_type::ckks);
    enc_params_.set_poly_modulus_degree(params_.poly_modulus_degree);
    enc_params_.set_coeff_modulus(seal::CoeffModulus::Create(
        params_.poly_modulus_degree, params_.coeff_modulus_bits));

    context_ = std::make_shared<seal::SEALContext>(enc_params_);

    // Recreate encoder and evaluator
    encoder_ = std::make_unique<seal::CKKSEncoder>(*context_);
    slot_count_ = encoder_->slot_count();
    evaluator_ = std::make_unique<seal::Evaluator>(*context_);

    // Invalidate existing encryptor/decryptor/keys; caller should call
    // generateKeys() or loadKeys() as appropriate.
    encryptor_.reset();
    decryptor_.reset();
    public_key_ = seal::PublicKey();
    secret_key_ = seal::SecretKey();
    relin_keys_ = seal::RelinKeys();
    galois_keys_ = seal::GaloisKeys();

    std::cout << "CryptoUtils: reinitialized SEAL context with poly_degree="
              << params_.poly_modulus_degree << " and coeff_modulus_bits="
              << params_.coeff_modulus_bits.size() << std::endl;
}

bool CryptoUtils::loadKeys(const std::string& dir) {
    try {
        fs::path base_dir(dir);
        
        // Load public key
        std::ifstream pk_file(base_dir / "public_key.bin", std::ios::binary);
        if (!pk_file) return false;
        public_key_.load(*context_, pk_file);
        
        // Load secret key
        std::ifstream sk_file(base_dir / "secret_key.bin", std::ios::binary);
        if (!sk_file) return false;
        secret_key_.load(*context_, sk_file);
        
        // Load relinearization keys
        std::ifstream relin_file(base_dir / "relin_keys.bin", std::ios::binary);
        if (!relin_file) return false;
        relin_keys_.load(*context_, relin_file);
        
        // Load Galois keys
        std::ifstream galois_file(base_dir / "galois_keys.bin", std::ios::binary);
        if (!galois_file) return false;
        galois_keys_.load(*context_, galois_file);
        
        // Initialize encryptor and decryptor
        encryptor_ = std::make_unique<seal::Encryptor>(*context_, public_key_);
        decryptor_ = std::make_unique<seal::Decryptor>(*context_, secret_key_);
        
        std::cout << "Keys loaded from " << dir << std::endl;
        return true;
    } catch (const std::exception& e) {
        std::cerr << "Error loading keys: " << e.what() << std::endl;
        return false;
    }
}

bool CryptoUtils::saveKeys(const std::string& dir) const {
    try {
        fs::create_directories(dir);
        fs::path base_dir(dir);
        
        // Save public key
        std::ofstream pk_file(base_dir / "public_key.bin", std::ios::binary);
        public_key_.save(pk_file);
        
        // Save secret key
        std::ofstream sk_file(base_dir / "secret_key.bin", std::ios::binary);
        secret_key_.save(sk_file);
        
        // Save relinearization keys
        std::ofstream relin_file(base_dir / "relin_keys.bin", std::ios::binary);
        relin_keys_.save(relin_file);
        
        // Save Galois keys
        std::ofstream galois_file(base_dir / "galois_keys.bin", std::ios::binary);
        galois_keys_.save(galois_file);
        
        std::cout << "Keys saved to " << dir << std::endl;
        return true;
    } catch (const std::exception& e) {
        std::cerr << "Error saving keys: " << e.what() << std::endl;
        return false;
    }
}

EncryptedVector CryptoUtils::encrypt(const Vector& vec) {
    return encrypt(vec.data, vec.id);
}

EncryptedVector CryptoUtils::encrypt(const std::vector<double>& data, 
                                     const std::string& id) {
    // Create plaintext
    seal::Plaintext pt;
    encoder_->encode(data, params_.scale, pt);

    // Encrypt
    seal::Ciphertext ct;
    encryptor_->encrypt(pt, ct);
    
    return EncryptedVector(ct, id, data.size());
}

std::vector<double> CryptoUtils::decrypt(const EncryptedVector& enc) {
    return decrypt(enc.ciphertext);
}

std::vector<double> CryptoUtils::decrypt(const seal::Ciphertext& ct) {
    seal::Plaintext pt;
    decryptor_->decrypt(ct, pt);

    std::vector<double> result;
    encoder_->decode(pt, result);
    
    return result;
}

double CryptoUtils::decryptSingle(const seal::Ciphertext& ct) {
    seal::Plaintext pt;
    decryptor_->decrypt(ct, pt);

    std::vector<double> result;
    encoder_->decode(pt, result);
    
    return result.empty() ? 0.0 : result[0];
}

std::vector<EncryptedVector> CryptoUtils::encryptBatch(
    const std::vector<Vector>& vectors) {
    std::vector<EncryptedVector> result;
    result.reserve(vectors.size());
    
    for (const auto& vec : vectors) {
        result.push_back(encrypt(vec));
    }
    
    return result;
}

std::vector<std::vector<double>> CryptoUtils::decryptBatch(
    const std::vector<EncryptedVector>& enc_vectors) {
    std::vector<std::vector<double>> result;
    result.reserve(enc_vectors.size());
    
    for (const auto& enc : enc_vectors) {
        result.push_back(decrypt(enc));
    }
    
    return result;
}

bool CryptoUtils::saveEncryptedVector(const EncryptedVector& enc, 
                                      const std::string& path) const {
    try {
        std::ofstream file(path, std::ios::binary);
        enc.ciphertext.save(file);
        return true;
    } catch (const std::exception& e) {
        std::cerr << "Error saving encrypted vector: " << e.what() << std::endl;
        return false;
    }
}

EncryptedVector CryptoUtils::loadEncryptedVector(const std::string& path) const {
    EncryptedVector result;
    try {
        std::ifstream file(path, std::ios::binary);
        result.ciphertext.load(*context_, file);
    } catch (const std::exception& e) {
        std::cerr << "Error loading encrypted vector: " << e.what() << std::endl;
    }
    return result;
}

bool CryptoUtils::saveEncryptedIndex(const EncryptedIndex& index, 
                                     const std::string& dir) const {
    try {
        fs::create_directories(dir);
        
        // Save metadata
        std::ofstream meta_file(dir + "/index_meta.bin", std::ios::binary);
        meta_file.write(reinterpret_cast<const char*>(&index.total_vectors), 
                        sizeof(size_t));
        meta_file.write(reinterpret_cast<const char*>(&index.dimension), 
                        sizeof(size_t));
        size_t n_clusters = index.clusters.size();
        meta_file.write(reinterpret_cast<const char*>(&n_clusters), 
                        sizeof(size_t));
        
        // Save each cluster
        for (size_t i = 0; i < index.clusters.size(); ++i) {
            const auto& cluster = index.clusters[i];
            std::string cluster_dir = dir + "/cluster_" + std::to_string(i);
            fs::create_directories(cluster_dir);
            
            // Save centroid
            std::ofstream centroid_file(cluster_dir + "/centroid.bin", 
                                        std::ios::binary);
            cluster.enc_centroid.ciphertext.save(centroid_file);
            
            // Save nodes
            for (const auto& [node_id, node] : cluster.nodes) {
                std::ofstream node_file(cluster_dir + "/node_" + node_id + ".bin", 
                                        std::ios::binary);
                node.enc_vector.ciphertext.save(node_file);
            }
        }
        
        return true;
    } catch (const std::exception& e) {
        std::cerr << "Error saving encrypted index: " << e.what() << std::endl;
        return false;
    }
}

EncryptedIndex CryptoUtils::loadEncryptedIndex(const std::string& dir) const {
    EncryptedIndex index;
    // Implementation would mirror saveEncryptedIndex
    // Omitted for brevity - would load all clusters and nodes
    return index;
}

}  // namespace prag