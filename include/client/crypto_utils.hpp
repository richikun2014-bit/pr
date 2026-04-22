/**
 * @file crypto_utils.hpp
 * @brief Cryptographic utilities for CKKS encryption/decryption
 * 
 * This module provides the client-side cryptographic operations
 * including key generation, encryption, and decryption for the
 * CKKS homomorphic encryption scheme.
 */

#ifndef PRAG_CLIENT_CRYPTO_UTILS_HPP
#define PRAG_CLIENT_CRYPTO_UTILS_HPP

#include <memory>
#include <seal/seal.h>
#include "common/config.hpp"
#include "common/types.hpp"

namespace prag {

/**
 * @class CryptoUtils
 * @brief CKKS cryptographic utilities for client operations
 * 
 * This class wraps Microsoft SEAL's CKKS functionality for:
 * - Key generation (pk, sk, evk)
 * - Vector encryption
 * - Ciphertext decryption
 * - Serialization/deserialization
 */
class CryptoUtils {
public:
    /**
     * @brief Constructor with CKKS parameters
     * @param params CKKS parameters
     */
    explicit CryptoUtils(const CKKSParams& params);
    
    /**
     * @brief Destructor
     */
    ~CryptoUtils();
    
    // =========================================================================
    // Key Management
    // =========================================================================
    
    /**
     * @brief Generate all keys (pk, sk, relin_keys, galois_keys)
     */
    void generateKeys();
    
    /**
     * @brief Load keys from directory
     * @param dir Directory containing key files
     * @return true on success
     */
    bool loadKeys(const std::string& dir);
    
    /**
     * @brief Save keys to directory
     * @param dir Directory to save key files
     * @return true on success
     */
    bool saveKeys(const std::string& dir) const;
    
    /**
     * @brief Get public key
     * @return Public key reference
     */
    const seal::PublicKey& getPublicKey() const { return public_key_; }
    
    /**
     * @brief Get secret key
     * @return Secret key reference
     */
    const seal::SecretKey& getSecretKey() const { return secret_key_; }
    
    /**
     * @brief Get relinearization keys
     * @return RelinKeys reference
     */
    const seal::RelinKeys& getRelinKeys() const { return relin_keys_; }
    
    /**
     * @brief Get Galois keys
     * @return GaloisKeys reference
     */
    const seal::GaloisKeys& getGaloisKeys() const { return galois_keys_; }
    
    // =========================================================================
    // Encryption/Decryption
    // =========================================================================
    
    /**
     * @brief Encrypt a plaintext vector
     * @param vec Plaintext vector
     * @return Encrypted vector
     */
    EncryptedVector encrypt(const Vector& vec);
    
    /**
     * @brief Encrypt raw vector data
     * @param data Vector data
     * @param id Vector identifier
     * @return Encrypted vector
     */
    EncryptedVector encrypt(const std::vector<double>& data, const std::string& id);
    
    /**
     * @brief Decrypt a ciphertext to plaintext vector
     * @param enc Encrypted vector
     * @return Plaintext vector data
     */
    std::vector<double> decrypt(const EncryptedVector& enc);
    
    /**
     * @brief Decrypt a ciphertext
     * @param ct Ciphertext
     * @return Plaintext vector data
     */
    std::vector<double> decrypt(const seal::Ciphertext& ct);
    
    /**
     * @brief Decrypt a single value from ciphertext (first slot)
     * @param ct Ciphertext
     * @return Plaintext value
     */
    double decryptSingle(const seal::Ciphertext& ct);
    
    // =========================================================================
    // Batch Operations
    // =========================================================================
    
    /**
     * @brief Encrypt multiple vectors
     * @param vectors Plaintext vectors
     * @return Encrypted vectors
     */
    std::vector<EncryptedVector> encryptBatch(const std::vector<Vector>& vectors);
    
    /**
     * @brief Decrypt multiple ciphertexts
     * @param enc_vectors Encrypted vectors
     * @return Plaintext vectors
     */
    std::vector<std::vector<double>> decryptBatch(
        const std::vector<EncryptedVector>& enc_vectors);
    
    // =========================================================================
    // Serialization
    // =========================================================================
    
    /**
     * @brief Save encrypted vector to file
     * @param enc Encrypted vector
     * @param path Output file path
     * @return true on success
     */
    bool saveEncryptedVector(const EncryptedVector& enc, 
                             const std::string& path) const;
    
    /**
     * @brief Load encrypted vector from file
     * @param path Input file path
     * @return Encrypted vector
     */
    EncryptedVector loadEncryptedVector(const std::string& path) const;
    
    /**
     * @brief Save encrypted index to directory
     * @param index Encrypted index
     * @param dir Output directory
     * @return true on success
     */
    bool saveEncryptedIndex(const EncryptedIndex& index, 
                            const std::string& dir) const;
    
    /**
     * @brief Load encrypted index from directory
     * @param dir Input directory
     * @return Encrypted index
     */
    EncryptedIndex loadEncryptedIndex(const std::string& dir) const;
    
    // =========================================================================
    // Context Access
    // =========================================================================
    
    /**
     * @brief Get SEAL context
     * @return Shared pointer to context
     */
    std::shared_ptr<seal::SEALContext> getContext() const { return context_; }
    
    /**
     * @brief Get CKKS encoder
     * @return Encoder reference
     */
    seal::CKKSEncoder& getEncoder() { return *encoder_; }

    /**
     * @brief Get SEAL evaluator
     * @return Evaluator reference
     */
    seal::Evaluator& getEvaluator() { return *evaluator_; }
    
    /**
     * @brief Get number of slots available
     * @return Number of slots
     */
    size_t getSlotCount() const { return slot_count_; }

    /**
     * @brief Reinitialize SEAL context and related helpers with new CKKS params.
     * This will recreate `context_`, `encoder_`, and `evaluator_`. Keys
     * should be regenerated or reloaded after calling this if parameters changed.
     */
    void reinitContext(const CKKSParams& params);

    /**
     * @brief Get current CKKS params
     */
    CKKSParams getParams() const { return params_; }

    /**
     * @brief Set CKKS params (does not automatically reinit context)
     */
    void setParams(const CKKSParams& params) { params_ = params; }

private:
    CKKSParams params_;  ///< CKKS parameters
    
    // SEAL components
    std::shared_ptr<seal::SEALContext> context_;
    seal::EncryptionParameters enc_params_;
    seal::PublicKey public_key_;
    seal::SecretKey secret_key_;
    seal::RelinKeys relin_keys_;
    seal::GaloisKeys galois_keys_;
    std::unique_ptr<seal::CKKSEncoder> encoder_;
    std::unique_ptr<seal::Encryptor> encryptor_;
    std::unique_ptr<seal::Decryptor> decryptor_;
    std::unique_ptr<seal::Evaluator> evaluator_;
    
    size_t slot_count_;  ///< Number of slots in ciphertext
};

}  // namespace prag

#endif  // PRAG_CLIENT_CRYPTO_UTILS_HPP