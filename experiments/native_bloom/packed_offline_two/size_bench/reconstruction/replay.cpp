// Research wire profile for the packed rank-eight public verifier.
#include "public_statement.inc"
#include "compact_codec.hpp"
#include "reconstruction.hpp"

namespace {
constexpr uint32_t contextual_marker=0x31543852; // R8T1, little endian

Bytes splice_frame(const Params& p,const Bytes& frame,bool restore,const Poly* value=nullptr) {
    check(frame.size()>=tag_size+4 && frame.size()<=compact_wire::max_frame,"frame bounds");
    check(restore==(value!=nullptr),"field direction");
    Bytes tag(frame.begin(),frame.begin()+tag_size), encoded(frame.begin()+tag_size,frame.end());
    const auto old_id=restore?contextual_marker:compact_wire::new_marker;
    const auto new_id=restore?compact_wire::new_marker:contextual_marker;
    append(tag,tv_wire_lab(p,encoded,old_id,new_id,value));
    return tag;
}

// A standalone receiving path. Only the statement, public ring and R8T1 bytes are inputs.
// 'canonical' receives the original payment frame only if verification succeeds.
bool receive(const PublicSetup& s,const VerifyTemplate& verifier,const Bytes& env,
             const Bytes& short_frame,Bytes& canonical) {
    if(short_frame.size()<=tag_size || env.size()!=envelope_size)return false;
    try{
        Bytes tag(short_frame.begin(),short_frame.begin()+tag_size);
        auto pub=verifier.public_statement(env,tag);
        const compact_wire::Shape shape{s.level,unsigned(pub.prm.m)};
        const Poly zero{};
        const auto padded=compact_wire::decode(splice_frame(pub.prm,short_frame,true,&zero),shape);
        const Bytes hinted(padded.begin()+tag_size,padded.end());
        const auto raw=unpack_hinted_lab(pub.prm,hinted);
        Poly actual;
        if(!verify_derived_tv_lab(pub,s.ring,s.digest,message(s,env,tag),Signature{{},raw},actual))return false;
        canonical=compact_wire::decode(splice_frame(pub.prm,short_frame,true,&actual),shape);
        return true;
    }catch(const std::exception&){return false;}
}
}

int main(int argc,char** argv)try{
    check((argc==7||argc==8) && std::string(argv[1])=="roundtrip",
          "usage: program roundtrip PUBLIC_DIR ANH1_PROOFS R8T1_NEW_OUTPUT_DIR K THREADS REPEAT_LEGACY_CHECK");
    const unsigned level=unsigned(std::stoul(argv[5])),threads=unsigned(std::stoul(argv[6]));
    check(level<=6&&threads>=1&&threads<=64,"level/threads");
    set_fold_backend("auto");set_fold_threads(threads);
    PublicSetup setup(argv[2],level,threads);VerifyTemplate verifier(setup);
    check(fs::create_directory(argv[4]),"new output dir");
    const fs::path out=argv[4];
    for(const auto dir:{"compact","contextual","restored"})fs::create_directory(out/dir);
    if(argc==8)check(std::string(argv[7])=="0" || std::string(argv[7])=="1","invalid verification flag");
    const bool rerun=argc==7||std::string(argv[7])=="1";
    std::vector<Bytes> computed_tags;
    std::cout<<"world,slot,baseline_B,compact_B,contextual_B,saved_by_context_B,byte_identical,verified,contextual_receive_ms\n";
    for(size_t world=0;world<2;++world)for(size_t slot=0;slot<2;++slot){
        auto from=proof_name(argv[3],world,slot),to=proof_name(out/"contextual",world,slot);
        check(fs::file_size(from)<=compact_wire::max_frame,"reference frame cap");
        const auto baseline=read_exact(from,fs::file_size(from));
        check(baseline.size()>tag_size,"empty baseline frame");
        const Bytes tag(baseline.begin(),baseline.begin()+tag_size);
        const auto pub=verifier.public_statement(setup.envelopes[slot],tag);
        const auto& p=pub.prm;
        const compact_wire::Shape shape{level,unsigned(p.m)};
        const auto compact=compact_wire::encode(baseline,shape);
        save(proof_name(out/"compact",world,slot),compact);
        const auto contextual=splice_frame(p,compact,false);
        check(compact.size()==contextual.size()+D*4,"exact 256-byte omission");
        save(to,contextual);
        const auto incoming=read_exact(to,contextual.size());
        Bytes canonical;
        const auto start=Clock::now();
        check(receive(setup,verifier,setup.envelopes[slot],incoming,canonical),"contextual verification");
        const auto end=Clock::now();
        check(canonical==baseline,"original frame reconstructed byte-for-byte");
        save(proof_name(out/"restored",world,slot),canonical);
        if(rerun)check(verifier.verify_payload(setup,setup.envelopes[slot],canonical),"original verifier");
        computed_tags.emplace_back(incoming.begin(),incoming.begin()+tag_size);
        std::cout<<world<<","<<slot<<","<<baseline.size()<<","<<compact.size()<<","<<contextual.size()<<",256,1,1,"<<ms(start,end)<<"\n";
        if(!world&&!slot){
            auto altered=setup.envelopes[slot];altered.back()^=1;
            check(!receive(setup,verifier,altered,incoming,canonical),"wrong destination accepted");
            auto malformed=incoming;malformed[tag_size]^=1;
            check(!receive(setup,verifier,setup.envelopes[slot],malformed,canonical),"wrong marker accepted");
        }
    }
    check(computed_tags[0]!=computed_tags[1]&&computed_tags[0]==computed_tags[3]&&computed_tags[1]==computed_tags[2],"tags/order");
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
