#include "state.hpp"
#include <bloom/shake.h>
#include <sqlite3.h>
#include <algorithm>
#include <limits>
#include <stdexcept>
#include <type_traits>

namespace sparkpq::native_bloom::state {
namespace {
constexpr size_t MAX_WIRE=32*1024*1024, MAX_PROOF=128*1024, MAX_OPS=32;
constexpr uint64_t MAX_HEIGHT=4096; // bounded full replay research journal
void check(bool b,const char* s){if(!b)throw std::runtime_error(s);}
void sql(sqlite3* db,const char* s){check(sqlite3_exec(db,s,nullptr,nullptr,nullptr)==SQLITE_OK,sqlite3_errmsg(db));}
struct Stmt {
    sqlite3_stmt* p{};
    Stmt(sqlite3* db,const char* s){check(sqlite3_prepare_v2(db,s,-1,&p,nullptr)==SQLITE_OK,sqlite3_errmsg(db));}
    ~Stmt(){sqlite3_finalize(p);}
    Stmt(const Stmt&)=delete;
    int step(){return sqlite3_step(p);}
    void blob(int i,std::span<const uint8_t> b){check(b.size()<=MAX_WIRE&&sqlite3_bind_blob(p,i,b.data(),int(b.size()),SQLITE_TRANSIENT)==SQLITE_OK,"bind blob");}
    void integer(int i,uint64_t n){check(n<=MAX_HEIGHT&&sqlite3_bind_int64(p,i,sqlite3_int64(n))==SQLITE_OK,"bind integer");}
    Bytes bytes(int i){int n=sqlite3_column_bytes(p,i);check(n>=0&&size_t(n)<=MAX_WIRE,"database blob bound");
        if(n==0)return {};auto* b=static_cast<const uint8_t*>(sqlite3_column_blob(p,i));check(b,"database blob");return Bytes(b,b+n);}
};
struct Tx {
    sqlite3* db;bool finished{};
    explicit Tx(sqlite3* d):db(d){sql(db,"BEGIN IMMEDIATE");}
    ~Tx(){if(!finished)sqlite3_exec(db,"ROLLBACK",nullptr,nullptr,nullptr);}
    void commit(){sql(db,"COMMIT");finished=true;}
};
struct Writer {
    Bytes b;
    void num(uint64_t n,unsigned w=8){for(unsigned i=0;i<w;++i)b.push_back(uint8_t(n>>(8*i)));}
    void raw(std::span<const uint8_t> s){check(s.size()<=MAX_WIRE-b.size(),"wire bound");b.insert(b.end(),s.begin(),s.end());}
    void field(std::span<const uint8_t> s,size_t cap){check(s.size()<=cap,"field bound");num(s.size(),4);raw(s);}
    void coeff(const Coeffs& c){check(c.size()==2*bloom::D,"key/tag width");for(auto x:c){check(x<bloom::P,"residue");num(x,2);}}
    void poly(const bloom::Poly& c){for(auto x:c){check(x<bloom::P,"residue");num(x,2);}}
    void coin(const Coin& c){coeff(c.key);poly(c.commitment);field(c.note,4096);}
    void coins(const std::vector<Coin>& cs){check(cs.size()<=MAX_ITEMS,"coin count");num(cs.size(),1);for(auto& c:cs)coin(c);}
    void operation(const Operation& op){std::visit([&](const auto& t){
        using T=std::decay_t<decltype(t)>;
        if constexpr(std::is_same_v<T,MintPQ>){num(1,1);raw(t.funding);num(t.fee);coins(t.coins);field(t.value_proof,MAX_PROOF);}
        else{num(2,1);raw(t.anchor);num(t.fee);
            check(t.cover_start<=MAX_RING&&t.cover_count<=MAX_RING,"cover");num(t.cover_start,4);num(t.cover_count,4);
            check(t.inputs.size()<=MAX_ITEMS&&t.exits.size()<=MAX_ITEMS,"input/exit count");num(t.inputs.size(),1);
            for(auto& i:t.inputs){coeff(i.tag);poly(i.refreshed);field(i.proof,MAX_PROOF);}coins(t.coins);
            num(t.exits.size(),1);for(auto& e:t.exits){num(e.amount);field(e.script,1024);}field(t.value_proof,MAX_PROOF);}
    },op);}
};
struct Reader {
    const Bytes& b;size_t off{};
    std::span<const uint8_t> take(size_t n){check(n<=b.size()-off,"truncated wire");auto s=std::span<const uint8_t>(b).subspan(off,n);off+=n;return s;}
    uint64_t num(unsigned w=8){auto s=take(w);uint64_t n=0;for(unsigned i=0;i<w;++i)n|=uint64_t(s[i])<<(8*i);return n;}
    Seed seed(){Seed s{};auto a=take(s.size());std::copy(a.begin(),a.end(),s.begin());return s;}
    Bytes field(size_t cap){auto n=num(4);check(n<=cap,"field size");auto a=take(size_t(n));return {a.begin(),a.end()};}
    Coeffs coeff(){Coeffs c(2*bloom::D);for(auto& x:c){x=uint16_t(num(2));check(x<bloom::P,"residue");}return c;}
    bloom::Poly poly(){bloom::Poly c{};for(auto& x:c){x=uint32_t(num(2));check(x<bloom::P,"residue");}return c;}
    std::vector<Coin> coins(){auto n=num(1);check(n<=MAX_ITEMS,"coin count");std::vector<Coin> cs;for(size_t i=0;i<n;++i)cs.push_back({coeff(),poly(),field(4096)});return cs;}
    Operation operation(){
        auto type=num(1);if(type==1){MintPQ t;t.funding=seed();t.fee=num();t.coins=coins();t.value_proof=field(MAX_PROOF);return t;}
        check(type==2,"operation type");SpendPQ t;t.anchor=seed();t.fee=num();t.cover_start=size_t(num(4));t.cover_count=size_t(num(4));
        check(t.cover_start<=MAX_RING&&t.cover_count<=MAX_RING,"cover size");auto n=num(1);check(n<=MAX_ITEMS,"input count");
        for(size_t i=0;i<n;++i)t.inputs.push_back({coeff(),poly(),field(MAX_PROOF)});t.coins=coins();n=num(1);check(n<=MAX_ITEMS,"exit count");
        for(size_t i=0;i<n;++i)t.exits.push_back({num(),field(1024)});t.value_proof=field(MAX_PROOF);return t;
    }
};
Seed digest(const Bytes& b){Seed out{};bloom::Shake128(b).squeeze(out);return out;}
Bytes identity(const Suite& suite,const Seed& chain,const Seed& genesis,const std::map<Seed,Amount>& funding){
    Writer w;w.raw(Bytes{'P','Q','J',1});w.raw(suite.seed());w.raw(chain);w.raw(genesis);w.num(funding.size(),4);
    for(auto& [id,n]:funding){w.raw(id);w.num(n);}return w.b;
}
Seed pending_id(const Seed& tip){Writer w;w.raw(Bytes{'P','Q','M','P',1});w.raw(tip);return digest(w.b);}
}
Bytes encode(const Block& b){
    Writer w;w.raw(Bytes{'P','Q','B',1});w.raw(b.id);w.raw(b.parent);w.num(b.height);check(b.ops.size()<=MAX_OPS,"block operations");w.num(b.ops.size(),1);
    for(auto& op:b.ops)w.operation(op);check(w.b.size()<=MAX_WIRE,"wire bound");return w.b;
}
Block decode(const Bytes& b){
    check(b.size()<=MAX_WIRE,"wire size");Reader r{b};auto magic=r.take(4);check(std::equal(magic.begin(),magic.end(),Bytes{'P','Q','B',1}.begin()),"wire version");
    Block out;out.id=r.seed();out.parent=r.seed();out.height=r.num();auto n=r.num(1);check(n<=MAX_OPS,"operation count");
    for(size_t i=0;i<n;++i)out.ops.push_back(r.operation());check(r.off==b.size(),"trailing bytes");return out;
}
Seed funding_id(const Seed& chain,const Seed& txid,uint32_t vout){
    Writer w;w.raw(Bytes{'P','Q','F',1});w.raw(chain);w.raw(txid);w.num(vout,4);return digest(w.b);
}
Journal::Journal(std::string filename,Suite suite,Seed chain,Seed genesis,std::map<Seed,Amount> funding):
 suite_(std::move(suite)),chain_(chain),genesis_(genesis),funding_(std::move(funding)){
    if(sqlite3_open_v2(filename.c_str(),&db_,SQLITE_OPEN_READWRITE|SQLITE_OPEN_CREATE|SQLITE_OPEN_FULLMUTEX,nullptr)!=SQLITE_OK){if(db_)sqlite3_close(db_);throw std::runtime_error("open journal");}
    try{
        sqlite3_busy_timeout(db_,5000);sql(db_,"PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;");
        Tx tx(db_);sql(db_,"CREATE TABLE IF NOT EXISTS config(id INTEGER PRIMARY KEY CHECK(id=1), identity BLOB NOT NULL);"
           "CREATE TABLE IF NOT EXISTS blocks(height INTEGER PRIMARY KEY CHECK(height>0), id BLOB NOT NULL UNIQUE, body BLOB NOT NULL);");
        const auto expected=identity(suite_,chain_,genesis_,funding_);
        {Stmt q(db_,"SELECT identity FROM config WHERE id=1");int rc=q.step();if(rc==SQLITE_ROW)check(q.bytes(0)==expected,"wrong journal identity");
        else{check(rc==SQLITE_DONE,"journal config");Stmt insert(db_,"INSERT INTO config VALUES(1,?)");insert.blob(1,expected);check(insert.step()==SQLITE_DONE,"insert config");}}
        pool_=replay();tx.commit();
    }catch(...){sqlite3_close(db_);db_=nullptr;throw;}
}
Journal::~Journal(){if(db_)sqlite3_close(db_);}
const LabPool& Journal::pool()const{check(usable_&&pool_,"journal unavailable; reopen");return *pool_;}
std::unique_ptr<LabPool> Journal::replay()const{
    auto p=std::make_unique<LabPool>(suite_,chain_,genesis_,funding_);Stmt q(db_,"SELECT height,id,body FROM blocks ORDER BY height");
    for(;;){const int rc=q.step();if(rc==SQLITE_DONE)break;check(rc==SQLITE_ROW,"journal read");auto b=decode(q.bytes(2));
        check(b.height<=MAX_HEIGHT&&sqlite3_column_int64(q.p,0)==sqlite3_int64(b.height)&&q.bytes(1)==Bytes(b.id.begin(),b.id.end()),"journal row mismatch");
        check(p->connect(b)==Result::Ok,"journal replay rejected block");}
    return p;
}
bool Journal::matches()const{
    Stmt q(db_,"SELECT height,id FROM blocks ORDER BY height DESC LIMIT 1");auto rc=q.step();
    if(rc==SQLITE_DONE)return pool().height()==0;
    return rc==SQLITE_ROW&&sqlite3_column_int64(q.p,0)==sqlite3_int64(pool().height())&&q.bytes(1)==Bytes(pool().tip().begin(),pool().tip().end());
}
Result Journal::connect(const Block& b){
    if(b.height>MAX_HEIGHT)return Result::Limit;
    Bytes body;std::unique_ptr<LabPool> next;
    try{body=encode(b);next=std::make_unique<LabPool>(pool());auto result=next->connect(decode(body));if(result!=Result::Ok)return result;}
    catch(...){return Result::Invalid;}
    try{Tx tx(db_);if(!matches())return Result::BadTip;
        Stmt q(db_,"INSERT INTO blocks VALUES(?,?,?)");q.integer(1,b.height);q.blob(2,b.id);q.blob(3,body);check(q.step()==SQLITE_DONE,"journal insert");
        tx.commit();pool_.swap(next);pending_.clear();return Result::Ok;
    }catch(...){usable_=false;return Result::Invalid;}
}
Result Journal::disconnect(const Seed& id){
    if(!usable_||pool().height()==0||pool().tip()!=id)return Result::BadTip;
    try{Tx tx(db_);if(!matches())return Result::BadTip;
        {Stmt q(db_,"DELETE FROM blocks WHERE height=? AND id=?");q.integer(1,pool().height());q.blob(2,id);check(q.step()==SQLITE_DONE&&sqlite3_changes(db_)==1,"journal delete");}
        auto next=std::make_unique<LabPool>(pool());if(next->disconnect(id)!=Result::Ok)next=replay();
        tx.commit();pool_.swap(next);pending_.clear();return Result::Ok;
    }catch(...){usable_=false;return Result::Invalid;}
}
Result Journal::admit(const Operation& op){
    if(pending_.size()>=MAX_OPS)return Result::Limit;
    try{auto p=std::make_unique<LabPool>(pool());Block b{pending_id(pool().tip()),pool().tip(),pool().height()+1,pending_};b.ops.push_back(op);
        auto r=p->connect(decode(encode(b)));if(r==Result::Ok)pending_.push_back(op);return r;
    }catch(...){return Result::Invalid;}
}
}
