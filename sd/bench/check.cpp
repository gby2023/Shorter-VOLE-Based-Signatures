#include "api.hpp"
extern "C" {
#include "sdith_signature.h"
#ifdef BENCH_NEW_MODELING_UNOPTIMIZED
int new_modeling_direct_check(const signature_parameters*);
#endif
}
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

static void file(const std::string& path,std::vector<uint8_t>& data,bool write) {
  if(write) {
    std::ofstream out(path,std::ios::binary);out.write(reinterpret_cast<char*>(data.data()),data.size());
    if(!out)throw std::runtime_error("cannot write validation vector");
  } else {
    std::ifstream in(path,std::ios::binary);in.read(reinterpret_cast<char*>(data.data()),data.size());
    if(!in||in.peek()!=std::char_traits<char>::eof())throw std::runtime_error("invalid validation vector");
  }
}
int main(int argc,char** argv) {
  try {
    __builtin_cpu_init();
    if(argc!=4)throw std::runtime_error("usage: bench_check PARAMETER PREFIX write|read");
    const auto* a=bench_api(argv[1]);
    if(!a)throw std::runtime_error("unknown parameter");
    const bool write=std::strcmp(argv[3],"write")==0;
    if(!write&&std::strcmp(argv[3],"read"))throw std::runtime_error("unknown mode");
    std::vector<uint8_t> pk(a->public_key_bytes),sk(a->secret_key_bytes),sig(a->signature_bytes);
    std::vector<uint8_t> key_entropy(a->key_entropy_bytes),entropy(a->sign_entropy_bytes);
    for(size_t i=0;i<key_entropy.size();++i)key_entropy[i]=uint8_t(17*i+29);
    for(size_t i=0;i<entropy.size();++i)entropy[i]=uint8_t(31*i+7);
    void* raw=nullptr;
    if(posix_memalign(&raw,64,std::max<size_t>(a->scratch_bytes,64)))throw std::bad_alloc();
    std::unique_ptr<uint8_t,decltype(&std::free)> scratch(static_cast<uint8_t*>(raw),std::free);
    const uint8_t message[]="Direct evaluation equivalence";
    const size_t len=sizeof(message)-1;
    const std::string prefix=argv[2];
    if(write) {
#ifdef BENCH_NEW_MODELING_UNOPTIMIZED
      if(!new_modeling_direct_check(static_cast<const signature_parameters*>(a->parameters)))
        throw std::runtime_error("direct polynomial certificate failed");
#endif
      if(!a->keygen(*a,pk.data(),sk.data(),key_entropy.data(),scratch.get())||
          !a->sign(*a,sig.data(),message,len,sk.data(),entropy.data(),scratch.get()))
        throw std::runtime_error("deterministic signing failed");
      file(prefix+".pk",pk,true);file(prefix+".sk",sk,true);file(prefix+".sig",sig,true);
    } else {file(prefix+".pk",pk,false);file(prefix+".sig",sig,false);}
    if(!a->verify(*a,sig.data(),message,len,pk.data(),scratch.get()))
      throw std::runtime_error("signature verification failed");
    uint8_t changed[sizeof(message)];memcpy(changed,message,sizeof(message));changed[0]^=1;
    if(a->verify(*a,sig.data(),changed,len,pk.data(),scratch.get()))throw std::runtime_error("changed message accepted");
    sig[0]^=1;
    if(a->verify(*a,sig.data(),message,len,pk.data(),scratch.get()))throw std::runtime_error("changed signature accepted");
    std::printf("PASS %s %s deterministic/cross-verification/tamper-rejection\n",a->parameter,argv[3]);
  } catch(const std::exception& e) {std::fprintf(stderr,"check failed: %s\n",e.what());return 1;}
}
