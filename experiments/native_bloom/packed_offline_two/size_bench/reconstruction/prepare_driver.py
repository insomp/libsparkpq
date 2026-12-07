"""Expose the public statement builder in the pinned two-payment lab driver."""
from pathlib import Path
import sys

src,out = map(Path, sys.argv[1:])
text = src.read_text()
target = '''    bool verify_payload(const PublicSetup& s,const Bytes& env,const Bytes& payload) const {
        if(payload.size()<=tag_size||env.size()!=envelope_size)return false;
        Bytes tag(payload.begin(),payload.begin()+tag_size);'''
replacement = '''    PublicParams public_statement(const Bytes& env,const Bytes& tag) const {
        check(env.size()==envelope_size && tag.size()==tag_size,"public frame widths");'''
assert text.count(target)==1
text=text.replace(target,replacement)
target = '''        Bytes wire(payload.begin()+tag_size,payload.end());'''
replacement = '''        return pub;
    }
    bool verify_payload(const PublicSetup& s,const Bytes& env,const Bytes& payload) const {
        if(payload.size()<=tag_size||env.size()!=envelope_size)return false;
        Bytes tag(payload.begin(),payload.begin()+tag_size);
        auto pub=public_statement(env,tag);
        Bytes wire(payload.begin()+tag_size,payload.end());'''
assert text.count(target)==1
text=text.replace(target,replacement)
assert text.count("int main(int argc,char** argv)")==1
out.write_text(text.replace("int main(int argc,char** argv)","int base_offline_packed_main(int argc,char** argv)"))
