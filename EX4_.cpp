// mini_blockchain.cpp
// Compile: g++ -std=c++17 -O2 mini_blockchain.cpp -o mini_blockchain

#include <bits/stdc++.h>
#include <chrono>
using namespace std;
using namespace std::chrono;

// === SHA256 minimal (comme avant) ===
#include <iomanip>
typedef uint8_t u8; typedef uint32_t u32; typedef uint64_t u64;
struct SHA256 {
    u32 datalen; u64 bitlen; u32 state[8]; u8 data[64];
    static const u32 k[64];
    static u32 rotr(u32 x, u32 n){return (x>>n)|(x<<(32-n));}
    static u32 ch(u32 x,u32 y,u32 z){return (x&y)^(~x&z);}
    static u32 maj(u32 x,u32 y,u32 z){return (x&y)^(x&z)^(y&z);}
    static u32 bsig0(u32 x){return rotr(x,2)^rotr(x,13)^rotr(x,22);}
    static u32 bsig1(u32 x){return rotr(x,6)^rotr(x,11)^rotr(x,25);}
    static u32 ssig0(u32 x){return rotr(x,7)^rotr(x,18)^(x>>3);}
    static u32 ssig1(u32 x){return rotr(x,17)^rotr(x,19)^(x>>10);}
    void init(){datalen=0;bitlen=0;
        state[0]=0x6a09e667;state[1]=0xbb67ae85;state[2]=0x3c6ef372;
        state[3]=0xa54ff53a;state[4]=0x510e527f;state[5]=0x9b05688c;
        state[6]=0x1f83d9ab;state[7]=0x5be0cd19;}
    void transform(){
        u32 m[64];
        for(int i=0;i<16;i++)m[i]=(data[i*4]<<24)|(data[i*4+1]<<16)|(data[i*4+2]<<8)|(data[i*4+3]);
        for(int i=16;i<64;i++)m[i]=ssig1(m[i-2])+m[i-7]+ssig0(m[i-15])+m[i-16];
        u32 a=state[0],b=state[1],c=state[2],d=state[3],e=state[4],f=state[5],g=state[6],h=state[7];
        for(int i=0;i<64;i++){u32 t1=h+bsig1(e)+ch(e,f,g)+k[i]+m[i];
            u32 t2=bsig0(a)+maj(a,b,c);h=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;}
        state[0]+=a;state[1]+=b;state[2]+=c;state[3]+=d;
        state[4]+=e;state[5]+=f;state[6]+=g;state[7]+=h;}
    void update(const u8 *data_in,size_t len){for(size_t i=0;i<len;i++){
        data[datalen]=data_in[i];datalen++;if(datalen==64){transform();bitlen+=512;datalen=0;}}}
    void final(u8 hash[32]){
        size_t i=datalen;if(datalen<56){data[i++]=0x80;while(i<56)data[i++]=0;}
        else{data[i++]=0x80;while(i<64)data[i++]=0;transform();memset(data,0,56);}
        bitlen+=datalen*8;for(int j=0;j<8;j++)data[63-j]=(bitlen>>(8*j));
        transform();for(i=0;i<4;i++)for(int j=0;j<8;j++)hash[i+j*4]=(state[j]>>(24-i*8))&0xff;}
    static string hash_hex(const string &input){SHA256 ctx;ctx.init();
        ctx.update((const u8*)input.data(),input.size());u8 hash[32];ctx.final(hash);
        ostringstream oss;oss<<hex<<setfill('0');for(int i=0;i<32;i++)oss<<setw(2)<<(int)hash[i];
        return oss.str();}
};
const u32 SHA256::k[64] = {0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,
0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,
0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,
0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,
0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,
0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,
0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,
0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,
0xbef9a3f7,0xc67178f2};

// === Classes de la mini-blockchain ===
struct Transaction {
    string id, sender, receiver;
    double amount;
    Transaction(string i,string s,string r,double a):id(i),sender(s),receiver(r),amount(a){}
    string toString() const {
        return id + sender + receiver + to_string(amount);
    }
};

// ---- Merkle Tree ----
struct MerkleTree {
    string root;
    MerkleTree(const vector<Transaction>& txs){
        vector<string> hashes;
        for(auto&t:txs)hashes.push_back(SHA256::hash_hex(t.toString()));
        while(hashes.size()>1){
            vector<string> nxt;
            for(size_t i=0;i<hashes.size();i+=2){
                if(i+1<hashes.size())
                    nxt.push_back(SHA256::hash_hex(hashes[i]+hashes[i+1]));
                else nxt.push_back(SHA256::hash_hex(hashes[i]+hashes[i]));
            }
            hashes=nxt;
        }
        root=hashes.empty()?SHA256::hash_hex(""):hashes[0];
    }
};

// ---- Block ----
struct Block {
    int index;
    string prev_hash, merkle_root, hash;
    vector<Transaction> transactions;
    long timestamp;
    unsigned long nonce;
    Block(int idx,string prev,vector<Transaction> txs)
        :index(idx),prev_hash(prev),transactions(txs),nonce(0){
        timestamp=time(nullptr);
        MerkleTree mt(txs);
        merkle_root=mt.root;
        hash=calculateHash();
    }
    string calculateHash() const {
        string input=to_string(index)+prev_hash+merkle_root+to_string(timestamp)+to_string(nonce);
        return SHA256::hash_hex(input);
    }
    void mineBlock(int difficulty){
        string target(difficulty,'0');
        while(hash.substr(0,difficulty)!=target){
            nonce++;
            hash=calculateHash();
        }
    }
};

// ---- Blockchain ----
struct Blockchain {
    vector<Block> chain;
    int difficulty;
    Blockchain(int diff=2):difficulty(diff){
        vector<Transaction> genesis={Transaction("0","system","init",0)};
        chain.push_back(Block(0,"0",genesis));
    }
    Block& getLastBlock(){return chain.back();}
    void addBlock(Block newBlock){
        newBlock.prev_hash=getLastBlock().hash;
        newBlock.mineBlock(difficulty);
        chain.push_back(newBlock);
    }
    bool isChainValid(){
        for(size_t i=1;i<chain.size();i++){
            if(chain[i].hash!=chain[i].calculateHash())return false;
            if(chain[i].prev_hash!=chain[i-1].hash)return false;
        }
        return true;
    }
};

// ---- Validator (for PoS) ----
struct Validator {
    string name;
    double stake;
    Validator(string n,double s):name(n),stake(s){}
};

// ---- Proof of Stake ----
struct BlockchainPoS {
    vector<Block> chain;
    vector<Validator> validators;
    BlockchainPoS(){
        vector<Transaction> genesis={Transaction("0","system","init",0)};
        chain.push_back(Block(0,"0",genesis));
    }
    void addValidator(const Validator&v){validators.push_back(v);}
    string selectValidator(){
        double total=0;for(auto&v:validators)total+=v.stake;
        double r=(double)rand()/RAND_MAX*total,acc=0;
        for(auto&v:validators){acc+=v.stake;if(acc>=r)return v.name;}
        return validators.back().name;
    }
    void addBlock(vector<Transaction> txs){
        string validator=selectValidator();
        Block b(chain.size(),chain.back().hash,txs);
        b.hash=b.calculateHash()+"_"+validator;
        chain.push_back(b);
    }
};

// === Démo comparative ===
int main(){
    srand(time(nullptr));
    cout<<"=== MINI BLOCKCHAIN (PoW & PoS) ===\n\n";

    // Transactions
    vector<Transaction> txs1={
        {"1","Alice","Bob",10},{"2","Bob","Charlie",5},{"3","Charlie","Dave",2}};
    vector<Transaction> txs2={
        {"4","Eve","Frank",4},{"5","George","Hana",7}};

    // ---- PoW ----
    cout<<"[Proof of Work]\n";
    for(int diff=1; diff<=3; diff++){
        Blockchain chain(diff);
        auto start=steady_clock::now();
        chain.addBlock(Block(1,chain.getLastBlock().hash,txs1));
        chain.addBlock(Block(2,chain.getLastBlock().hash,txs2));
        auto end=steady_clock::now();
        double t=duration<double>(end-start).count();
        cout<<"  Difficulty "<<diff<<" : mined 2 blocks in "<<t<<" s\n";
    }

    // ---- PoS ----
    cout<<"\n[Proof of Stake]\n";
    BlockchainPoS pos;
    pos.addValidator({"ValidatorA",50});
    pos.addValidator({"ValidatorB",30});
    pos.addValidator({"ValidatorC",20});
    auto start=steady_clock::now();
    pos.addBlock(txs1);
    pos.addBlock(txs2);
    auto end=steady_clock::now();
    double tpos=duration<double>(end-start).count();
    cout<<"  PoS: validated 2 blocks in "<<tpos<<" s\n";

    cout<<"\n--- Verification ---\n";
    Blockchain validChain(2);
    validChain.addBlock(Block(1,validChain.getLastBlock().hash,txs1));
    cout<<"Chain valid? "<<(validChain.isChainValid()?"Yes":"No")<<"\n";

    cout<<"\n=> Conclusion : PoS est beaucoup plus rapide que PoW pour la même taille de chaîne.\n";
    return 0;
}
