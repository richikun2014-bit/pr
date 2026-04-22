# PRAG: Privacy-Preserving Retrieval-Augmented Generation

Experimental code implementation based on the paper "PRAG: Privacy-Preserving Retrieval-Augmented Generation through Encrypted Graph-Based Approximate Nearest Neighbor Search".

## Project Overview

PRAG is an end-to-end privacy-preserving RAG system that uses CKKS homomorphic encryption to perform vector retrieval in the ciphertext domain. The system supports dual-mode operation:

- **PRAG-I**: Non-interactive mode, using Chebyshev polynomial approximation for fully homomorphic retrieval
  - Latency: ~1.29s
  - Communication: ~4.12 MB
  - Recall: ~72.45%

- **PRAG-II**: Interactive mode, with client-assisted comparison operations
  - Latency: ~7.91s
  - Communication: ~78.55 MB
  - Recall: ~74.45%

## File Structure

```
pprag/
├── include/                    # Header files
│   ├── common/                 # Common modules
│   │   ├── config.hpp          # Configuration management
│   │   ├── types.hpp           # Data type definitions
│   │   ├── chebyshev.hpp       # Chebyshev polynomial approximation
│   │   └── mode_switch.hpp     # Mode switching management
│   ├── client/                 # Client modules
│   │   └── crypto_utils.hpp    # Encryption utilities (key generation, encryption/decryption)
│   └── server/                 # Server modules
│       ├── homomorphic_ops.hpp # Homomorphic operations (inner product, distance)
│       ├── retrieval_engine.hpp# Retrieval engine base class
│       ├── retrieval_prag1.hpp # PRAG-I retrieval implementation
│       ├── retrieval_prag2.hpp # PRAG-II retrieval implementation
│       ├── update_engine.hpp   # Update engine base class
│       ├── update_prag1.hpp    # PRAG-I update implementation
│       └── update_prag2.hpp    # PRAG-II update implementation
├── src/                        # Source files
│   ├── common/                 # Common module implementations
│   ├── client/                 # Client implementations
│   ├── server/                 # Server implementations
│   ├── main_client.cpp         # Client main program
│   └── main_server.cpp         # Server main program
├── tests/                      # Test files
├── CMakeLists.txt              # CMake build configuration
└── README.md                   # This document
```

## Module Division

### 1. Common Modules

| Module | Function |
|--------|----------|
| `config` | CKKS parameters, HNSW parameters, system configuration |
| `types` | Encrypted vector, encrypted node, encrypted index data structures |
| `chebyshev` | Chebyshev polynomial approximation for ciphertext comparison |
| `mode_switch` | PRAG-I/PRAG-II mode switching |

### 2. Client Modules

| Module | Function |
|--------|----------|
| `crypto_utils` | Key generation, vector encryption/decryption, result decryption |

### 3. Server Modules

| Module | Function |
|--------|----------|
| `homomorphic_ops` | Homomorphic inner product, homomorphic distance computation |
| `retrieval_prag1` | PRAG-I ciphertext retrieval |
| `retrieval_prag2` | PRAG-II ciphertext retrieval |
| `update_prag1` | PRAG-I ciphertext update |
| `update_prag2` | PRAG-II ciphertext update |

## Data Flow

```
┌─────────────────────────────────────────────────────────────────┐
│                         SETUP PHASE                             │
├─────────────────────────────────────────────────────────────────┤
│  Client                                    Server                │
│  ┌──────────┐                             ┌──────────┐          │
│  │ 1.Generate│                             │          │          │
│  │   Keys    │                             │          │          │
│  │ (pk,sk,evk)                             │          │          │
│  └────┬─────┘                             │          │          │
│       │                                    │          │          │
│  ┌────▼─────┐                             │          │          │
│  │ 2.Encrypt│                             │          │          │
│  │  Vectors │                             │          │          │
│  │ ct_v = Enc(v)                            │          │          │
│  └────┬─────┘                             │          │          │
│       │                                    │          │          │
│       ├──────── Upload {ct_v, evk} ───────►│          │          │
│       │                                    │  ┌──────▼──┐       │
│       │                                    │  │ 3.Build  │       │
│       │                                    │  │  Index   │       │
│       │                                    │  │ - K-means│       │
│       │                                    │  │ - HNSW   │       │
│       │                                    │  └──────┬──┘       │
│       │◄─────── Return encrypted centroids ────────┤       │          │
│  ┌────▼─────┐                             │          │          │
│  │ 4.Decrypt│                             │          │          │
│  │ Centroids│                             │          │          │
│  │ for routing                             │          │          │
│  └──────────┘                             └──────────┘          │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│                       RETRIEVAL PHASE                           │
├─────────────────────────────────────────────────────────────────┤
│  Client                                    Server                │
│  ┌──────────┐                             ┌──────────┐          │
│  │ 1.Embed   │                             │          │          │
│  │  Query    │                             │          │          │
│  │ v_q = Emb(q)                             │          │          │
│  └────┬─────┘                             │          │          │
│       │                                    │          │          │
│  ┌────▼─────┐                             │          │          │
│  │ 2.Select │                             │          │          │
│  │ Clusters │                             │          │          │
│  │ (using centroids)                        │          │          │
│  └────┬─────┘                             │          │          │
│       │                                    │          │          │
│  ┌────▼─────┐                             │          │          │
│  │ 3.Encrypt│                             │          │          │
│  │  Query   │                             │          │          │
│  │ ct_q = Enc(v_q)                          │          │          │
│  └────┬─────┘                             │          │          │
│       │                                    │          │          │
│       ├──────── Send ct_q, cluster IDs ───►│          │          │
│       │                                    │  ┌──────▼──┐       │
│       │                                    │  │ 4.Ciphertext│    │
│       │                                    │  │  Retrieval  │    │
│       │                                    │  │ - HNSW traverse│ │
│       │                                    │  │ - Homo. IP  │    │
│       │                                    │  └──────┬──┘       │
│       │◄─────── Return encrypted results ───┤       │          │
│  ┌────▼─────┐                             │          │          │
│  │ 5.Decrypt│                             │          │          │
│  │ & Rerank │                             │          │          │
│  │ Return Top-k                             │          │          │
│  └──────────┘                             └──────────┘          │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│                        UPDATE PHASE                             │
├─────────────────────────────────────────────────────────────────┤
│  Client                                    Server                │
│  ┌──────────┐                             ┌──────────┐          │
│  │ 1.Encrypt│                             │          │          │
│  │ New Vector                              │          │          │
│  └────┬─────┘                             │          │          │
│       ├──────── Send ct_new ──────────────►│          │          │
│       │                                    │  ┌──────▼──┐       │
│       │                                    │  │ 2.Secure  │       │
│       │                                    │  │  Insert   │       │
│       │                                    │  │ - Layer traverse│ │
│       │                                    │  │ - Link nodes│    │
│       │                                    │  └──────┬──┘       │
│       │◄─────── Return update status ──────┤       │          │
│  ┌────▼─────┐                             │          │          │
│  │ 3.Confirm│                             │          │          │
│  │  Update  │                             │          │          │
│  └──────────┘                             └──────────┘          │
└─────────────────────────────────────────────────────────────────┘
```

## Core Algorithms

### 1. Vector Encryption (Client)

```cpp
// Encrypt vector using CKKS
EncryptedVector encrypt(const Vector& v) {
    // 1. Encode vector to plaintext polynomial
    Plaintext pt = encode(v.data);
    // 2. Encrypt using public key
    Ciphertext ct = Encrypt(pk, pt);
    return {ct, v.id, v.dimension};
}
```

### 2. Ciphertext Retrieval (Server)

```cpp
// PRAG-I: Using Chebyshev approximation
vector<SearchResult> search(Ciphertext enc_query, Index index) {
    // 1. Hierarchical HNSW traversal from top layer
    for (layer = max_layer; layer >= 0; layer--) {
        // 2. Compute encrypted distances to candidates
        for (candidate in candidates) {
            enc_dist = homoDistance(enc_query, candidate.enc_vector);
        }
        // 3. Select next entry using Chebyshev weights
        weights = chebyshevApprox(enc_distances);
        next_entry = selectMax(weights);
    }
    // 4. Return encrypted similarity scores
    return results;
}
```

### 3. Ciphertext Update (Server)

```cpp
// Secure insert into HNSW
bool insert(EncryptedVector enc_new, Cluster cluster) {
    // 1. Random layer assignment
    layer = randomLayer();
    // 2. Traverse from top layer to find insertion position
    for (l = max_layer; l >= 0; l--) {
        // 3. Select neighbors using homomorphic distance
        neighbors = findNeighbors(enc_new, l);
        // 4. Establish bidirectional links
        link(new_node, neighbors);
    }
    return true;
}
```

## Dependencies

- **Microsoft SEAL 4.1+**: CKKS homomorphic encryption library
- **C++17**: Standard library
- **CMake 3.14+**: Build system

## Build

```bash
# Install SEAL (Windows)
vcpkg install seal

# Build
mkdir build && cd build
cmake .. -DSEAL_DIR=/path/to/seal
cmake --build . --config Release

# Run client
./bin/prag_client --gen-keys
./bin/prag_client --encrypt vectors.txt

# Run server
./bin/prag_server --mode 1 --port 8080
```

## Usage Examples

### 1. Generate Keys

```bash
./prag_client --gen-keys --mode 1
```

### 2. Encrypt Vectors

```bash
./prag_client --encrypt vectors.json --output enc_vectors/
```

### 3. Start Server

```bash
./prag_server --mode 1 --load-index ./index --port 8080
```

### 4. Execute Query

```bash
./prag_client --query "search query" --mode 1
```

## Security

- **Data Privacy**: CKKS IND-CPA security ensures semantic security of encrypted vectors
- **Query Privacy**: Query vectors are encrypted before sending, server cannot learn query content
- **Result Privacy**: Similarity scores are encrypted when returned, server cannot learn ranking results
- **Access Pattern Mitigation**: Dummy traversals and periodic re-encryption mitigate graph reconstruction attacks

## Performance Metrics

| Metric | PRAG-I | PRAG-II |
|--------|--------|---------|
| Recall (Top-10) | 72.45% | 74.45% |
| Retrieval Latency | 1.29s | 7.91s |
| Communication | 4.12 MB | 78.55 MB |
| Update Time | 7.28 ms | 5.44 ms |

## Reference

```bibtex
@article{prag2025,
  title={PRAG: Privacy-Preserving Retrieval-Augmented Generation through 
         Encrypted Graph-Based Approximate Nearest Neighbor Search},
  author={Li, Zhijun and Xu, Minghui and Qi, Huayi and others},
  journal={IEEE Transactions on Information Forensics and Security},
  year={2025}
}
```

## License

MIT License