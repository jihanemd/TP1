// blockchain.cpp
// Simplified Merkle Tree + PoW + PoS educational implementation in C++
// Compile: g++ -std=c++17 -O2 blockchain.cpp -o blockchain

#include <bits/stdc++.h>
#include <chrono>
using namespace std;
using u64 = uint64_t;
using steady_clock = std::chrono::steady_clock;
using namespace std::chrono;

// ------------------------------
// Minimal SHA-256 implementation (public-domain style, small)
// Source: adapted minimal implementation for educational use
// ------------------------------
typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;

struct SHA256 {
    u32 datalen;
    u64 bitlen;
    u32 state[8];
    u8 data[64];

    static u32 rotr(u32 x, u32 n){ return (x >> n) | (x << (32-n)); }
    static u32 ch(u32 x, u32 y, u32 z){ return (x & y) ^ (~x & z); }
    static u32 maj(u32 x, u32 y, u32 z){ return (x & y) ^ (x & z) ^ (y & z); }
    static u32 bsig0(u32 x){ return rotr(x,2) ^ rotr(x,13) ^ rotr(x,22); }
    static u32 bsig1(u32 x){ return rotr(x,6) ^ rotr(x,11) ^ rotr(x,25); }
    static u32 ssig0(u32 x){ return rotr(x,7) ^ rotr(x,18) ^ (x >> 3); }
    static u32 ssig1(u32 x){ return rotr(x,17) ^ rotr(x,19) ^ (x >> 10); }

    static const u32 k[64];

    void init(){
        datalen = 0;
        bitlen = 0;
        state[0] = 0x6a09e667;
        state[1] = 0xbb67ae85;
        state[2] = 0x3c6ef372;
        state[3] = 0xa54ff53a;
        state[4] = 0x510e527f;
        state[5] = 0x9b05688c;
        state[6] = 0x1f83d9ab;
        state[7] = 0x5be0cd19;
    }

    void transform(){
        u32 m[64];
        for (int i=0;i<16;i++){
            m[i] = (data[i*4] << 24) | (data[i*4+1] << 16) | (data[i*4+2] << 8) | (data[i*4+3]);
        }
        for (int i=16;i<64;i++){
            m[i] = ssig1(m[i-2]) + m[i-7] + ssig0(m[i-15]) + m[i-16];
        }
        u32 a = state[0];
        u32 b = state[1];
        u32 c = state[2];
        u32 d = state[3];
        u32 e = state[4];
        u32 f = state[5];
        u32 g = state[6];
        u32 h = state[7];
        for (int i=0;i<64;i++){
            u32 t1 = h + bsig1(e) + ch(e,f,g) + k[i] + m[i];
            u32 t2 = bsig0(a) + maj(a,b,c);
            h = g;
            g = f;
            f = e;
            e = d + t1;
            d = c;
            c = b;
            b = a;
            a = t1 + t2;
        }
        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
    }

    void update(const uint8_t *data_in, size_t len){
        for (size_t i=0;i<len;i++){
            data[datalen] = data_in[i];
            datalen++;
            if (datalen == 64){
                transform();
                bitlen += 512;
                datalen = 0;
            }
        }
    }

    void final(uint8_t hash[32]){
        size_t i = datalen;
        // Pad whatever data is left in the buffer.
        if (datalen < 56) {
          data[i++] = 0x80;
          while (i < 56) data[i++] = 0x00;
        } else {
          data[i++] = 0x80;
          while (i < 64) data[i++] = 0x00;
          transform();
          memset(data, 0, 56);
        }
        bitlen += datalen * 8;
        data[63] = bitlen;
        data[62] = bitlen >> 8;
        data[61] = bitlen >> 16;
        data[60] = bitlen >> 24;
        data[59] = bitlen >> 32;
        data[58] = bitlen >> 40;
        data[57] = bitlen >> 48;
        data[56] = bitlen >> 56;
        transform();
        for (i = 0; i < 4; ++i) {
            for (int j = 0; j < 8; ++j) {
                hash[i + (j * 4)] = (state[j] >> (24 - i * 8)) & 0x000000ff;
            }
        }
    }

    static string hash_hex(const string &input){
        SHA256 ctx;
        ctx.init();
        ctx.update((const u8*)input.data(), input.size());
        u8 hash[32];
        ctx.final(hash);
        std::ostringstream oss;
        oss << std::hex << std::setfill('0');
        for (int i=0;i<32;i++){
            oss << std::setw(2) << (int)hash[i];
        }
        return oss.str();
    }
};

const u32 SHA256::k[64] = {
  0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
  0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
  0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
  0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
  0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
  0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
  0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
  0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

// ------------------------------
// Merkle Tree (binary, hashing leaves and parent pairs)
// ------------------------------
string hash_pair(const string &a, const string &b){
    // concatenate and hash
    return SHA256::hash_hex(a + b);
}

struct MerkleTree {
    vector<string> leaves;
    string root;

    MerkleTree(const vector<string> &txs){
        for (auto &t : txs){
            leaves.push_back(SHA256::hash_hex(t));
        }
        build();
    }

    void build(){
        if (leaves.empty()){
            root = SHA256::hash_hex("");
            return;
        }
        vector<string> layer = leaves;
        while (layer.size() > 1){
            vector<string> next;
            for (size_t i=0;i<layer.size();i+=2){
                if (i+1 < layer.size()){
                    next.push_back(hash_pair(layer[i], layer[i+1]));
                } else {
                    // duplicate the last node (common Merkle approach)
                    next.push_back(hash_pair(layer[i], layer[i]));
                }
            }
            layer = move(next);
        }
        root = layer[0];
    }

    string get_root() const { return root; }
};

// ------------------------------
// Block, PoW Blockchain
// ------------------------------
struct Block {
    uint64_t index;
    string prev_hash;
    string merkle_root;
    uint64_t nonce;
    string data;
    string hash;
    time_t timestamp;

    Block() = default;
    Block(uint64_t idx, const string &prev, const string &merkle, const string &d)
    : index(idx), prev_hash(prev), merkle_root(merkle), nonce(0), data(d), timestamp(time(nullptr)) {
        hash = compute_hash();
    }

    string header() const {
        std::ostringstream oss;
        oss << index << prev_hash << merkle_root << timestamp << nonce << data;
        return oss.str();
    }

    string compute_hash() const {
        return SHA256::hash_hex(header());
    }
};

// returns true if hash has at least difficulty leading hex zeros
bool meets_difficulty(const string &hex_hash, int difficulty_hex_zeros){
    for (int i=0;i<difficulty_hex_zeros;i++){
        if (i >= (int)hex_hash.size()) return false;
        if (hex_hash[i] != '0') return false;
    }
    return true;
}

struct BlockchainPoW {
    vector<Block> chain;
    int difficulty; // number of leading '0' hex chars required

    BlockchainPoW(int diff=1) : difficulty(diff) {
        // genesis
        Block g(0, "0", SHA256::hash_hex("genesis"), "genesis");
        g.hash = g.compute_hash();
        chain.push_back(g);
    }

    Block last_block() const { return chain.back(); }

    // mine a single block: return time taken in seconds (double)
    double mine_block(const vector<string> &txs, uint64_t index, string data){
        MerkleTree mt(txs);
        Block b(index, last_block().hash, mt.get_root(), data);
        auto start = steady_clock::now();
        uint64_t maxnonce = UINT64_MAX;
        for (uint64_t n = 0; n < maxnonce; ++n){
            b.nonce = n;
            b.timestamp = time(nullptr);
            b.hash = b.compute_hash();
            if (meets_difficulty(b.hash, difficulty)){
                chain.push_back(b);
                auto end = steady_clock::now();
                duration<double> diff = end - start;
                return diff.count();
            }
            // optional tiny sleep to avoid locking CPU too hard in debug (commented)
            // if (n % 1000000 == 0) this_thread::sleep_for(milliseconds(0));
        }
        return -1.0;
    }
};

// ------------------------------
// Simple PoS Implementation
// - A set of validators with stakes
// - For each block, pick a validator weighted by stake (roulette wheel)
// - That validator "signs" the block immediately (no mining loops)
// We simulate validation time overhead (small) and measure wall-clock
// ------------------------------
struct Validator {
    string id;
    uint64_t stake;
    Validator(const string &i="", uint64_t s=0) : id(i), stake(s) {}
};

struct BlockchainPoS {
    vector<Block> chain;
    vector<Validator> validators;
    uint64_t total_stake;

    BlockchainPoS() : total_stake(0) {
        Block g(0, "0", SHA256::hash_hex("genesis-pos"), "genesis-pos");
        g.hash = g.compute_hash();
        chain.push_back(g);
    }

    void add_validator(const Validator &v){
        validators.push_back(v);
        total_stake += v.stake;
    }

    // pick validator index using weighted randomness (std::mt19937)
    size_t pick_validator(std::mt19937 &rng){
        std::uniform_int_distribution<uint64_t> dist(1, total_stake);
        uint64_t r = dist(rng);
        uint64_t acc = 0;
        for (size_t i=0;i<validators.size();++i){
            acc += validators[i].stake;
            if (r <= acc) return i;
        }
        return validators.size() - 1;
    }

    double validate_block(const vector<string> &txs, uint64_t index, string data){
        MerkleTree mt(txs);
        Block b(index, chain.back().hash, mt.get_root(), data);
        auto start = steady_clock::now();
        // pick validator
        static thread_local std::mt19937 rng((unsigned)steady_clock::now().time_since_epoch().count());
        size_t v = pick_validator(rng);
        // in real PoS, validator would sign; here we set a small overhead
        // simulate signing time (very small)
        // this_thread::sleep_for(std::chrono::milliseconds(1)); // optional simulation
        // finalize block
        b.nonce = 0;
        b.timestamp = time(nullptr);
        b.hash = b.compute_hash();
        // push
        chain.push_back(b);
        auto end = steady_clock::now();
        duration<double> diff = end - start;
        return diff.count();
    }
};

// ------------------------------
// Utilities and demo
// ------------------------------
void print_hex_sample(const string &s){
    cout << s << "\n";
}

void demo_merkle(){
    cout << "=== Merkle Tree Demo ===\n";
    vector<string> txs = {
        "Alice pays Bob 10",
        "Bob pays Carol 5",
        "Carol pays Dave 2",
        "Eve pays Frank 4",
        "Gina pays Harry 7"
    };
    MerkleTree mt(txs);
    cout << "Leaves (hashed):\n";
    for (auto &t : txs) cout << "  " << SHA256::hash_hex(t) << "\n";
    cout << "Merkle root: " << mt.get_root() << "\n\n";
}

void demo_pow_vs_pos(){
    cout << "=== PoW vs PoS Demo ===\n\n";

    // PoW tests with varying difficulties (hex leading zeros)
    vector<int> difficulties = {1, 2, 3}; // increase as needed (3 may be slow depending on machine)
    size_t blocks_to_mine = 3;
    vector<string> txs = {"tx1", "tx2", "tx3"};

    for (int diff : difficulties){
        cout << "PoW with difficulty (leading hex zeros) = " << diff << "\n";
        BlockchainPoW chain(diff);
        double total_time = 0.0;
        for (size_t i=1;i<=blocks_to_mine;i++){
            double t = chain.mine_block(txs, i, "PoW block data " + to_string(i));
            cout << "  Mined block " << i << " in " << t << " s, hash=" << chain.last_block().hash << "\n";
            total_time += t;
        }
        cout << "  Total time for " << blocks_to_mine << " blocks: " << total_time << " s\n\n";
    }

    // PoS test
    cout << "PoS simulation with 4 validators (stakes 50,30,15,5)\n";
    BlockchainPoS poschain;
    poschain.add_validator({"ValA", 50});
    poschain.add_validator({"ValB", 30});
    poschain.add_validator({"ValC", 15});
    poschain.add_validator({"ValD", 5});

    double total_time_pos = 0.0;
    size_t blocks_to_validate = 3;
    for (size_t i=1;i<=blocks_to_validate;i++){
        double t = poschain.validate_block(txs, i, "PoS block data " + to_string(i));
        cout << "  Validated block " << i << " in " << t << " s, hash=" << poschain.chain.back().hash << "\n";
        total_time_pos += t;
    }
    cout << "  Total PoS time for " << blocks_to_validate << " blocks: " << total_time_pos << " s\n\n";

    cout << "Note: PoW times scale exponentially with difficulty; PoS validation here is immediate (no mining loop), so it is much faster in this simplified comparison.\n";
}

int main(){
    ios::sync_with_stdio(false);
    cin.tie(nullptr);

    cout << "SIMPLE BLOCKCHAIN IMPLEMENTATION (MERKLE, PoW, PoS)\n";
    cout << "Author: Educational example\n\n";
    demo_merkle();
    demo_pow_vs_pos();

    cout << "\nEnd of demo.\n";
    return 0;
}
