#include "api.hpp"
extern "C" {
#include "sdith_signature.h"
#ifdef BENCH_NEW_MODELING
#include "new_modeling_parameters.h"
#endif
}
#include <algorithm>
#include <cstring>
#include <string>

static const signature_parameters* params(const BenchApi& a) {
  return static_cast<const signature_parameters*>(a.parameters);
}
static bool keygen(const BenchApi& a,uint8_t* pk,uint8_t* sk,const uint8_t* e,uint8_t* t) {
  sdith_keygen(params(a),sk,pk,e,t); return true;
}
static bool sign(const BenchApi& a,uint8_t* s,const uint8_t* m,std::size_t n,
                 const uint8_t* k,const uint8_t* e,uint8_t* t) {
  sdith_sign(params(a),s,m,n,k,e,t); return true;
}
static bool verify(const BenchApi& a,const uint8_t* s,const uint8_t* m,std::size_t n,
                   const uint8_t* k,uint8_t* t) {
  return sdith_verify(params(a),s,m,n,k,t) != 0;
}
const BenchApi* bench_api(const char* name) {
  struct Entry {const char* name;const char* baseline;const signature_parameters* p;};
  static const Entry entries[] = {
#ifdef BENCH_NEW_MODELING
    {"L1_short","L1_short",&NEW_MODELING_CAT1_SHORT_PARAMETERS},
    {"L1_fast","L1_fast",&NEW_MODELING_CAT1_FAST_PARAMETERS},
    {"L3_short","L3_short",&NEW_MODELING_CAT3_SHORT_PARAMETERS},
    {"L3_fast","L3_fast",&NEW_MODELING_CAT3_FAST_PARAMETERS},
    {"L3_d3_short","L3_short",&NEW_MODELING_CAT3_D3_SHORT_PARAMETERS},
    {"L3_d3_fast","L3_fast",&NEW_MODELING_CAT3_D3_FAST_PARAMETERS},
    {"L5_short","L5_short",&NEW_MODELING_CAT5_SHORT_PARAMETERS},
    {"L5_fast","L5_fast",&NEW_MODELING_CAT5_FAST_PARAMETERS}
#else
    {"L1_short","L1_short",&CAT1_SHORT_PARAMETERS},
    {"L1_fast","L1_fast",&CAT1_FAST_PARAMETERS},
    {"L3_short","L3_short",&CAT3_SHORT_PARAMETERS},
    {"L3_fast","L3_fast",&CAT3_FAST_PARAMETERS},
    {"L5_short","L5_short",&CAT5_SHORT_PARAMETERS},
    {"L5_fast","L5_fast",&CAT5_FAST_PARAMETERS}
#endif
  };
  for (const auto& e: entries) if (!std::strcmp(name,e.name)) {
    static BenchApi a{}; static std::string desc;
    const auto* p=e.p;
    desc="lambda="+std::to_string(p->lambda)+";tau="+std::to_string(p->tau)+
      ";kappa="+std::to_string(p->kappa)+";n="+std::to_string(p->rsd_n)+
      ";w="+std::to_string(p->rsd_w)+";T="+std::to_string(p->target_topen)+
      ";pow="+std::to_string(p->proofow_w);
#ifdef BENCH_NEW_MODELING
    desc += ";eta="+std::to_string(p->encoding_eta)+";degree="+std::to_string(p->encoding_degree)+
      ";r="+std::to_string(p->rsd_codim);
#ifdef BENCH_NEW_MODELING_UNOPTIMIZED
    a.implementation="sd-sdith-v3-unoptimized";
#else
    a.implementation="sd-sdith-v3";
#endif
#else
    a.implementation="sdith-v3";
#endif
    a.parameter=e.name; a.baseline_parameter=e.baseline; a.algorithm_parameters=desc.c_str();
    a.public_key_bytes=sdith_public_key_bytes(p); a.secret_key_bytes=sdith_secret_key_bytes(p);
    a.signature_bytes=sdith_signature_bytes(p); a.key_entropy_bytes=sdith_keygen_entropy_bytes(p);
    a.sign_entropy_bytes=sdith_signature_entropy_bytes(p);
    a.scratch_bytes=std::max({sdith_keygen_tmp_bytes(p),sdith_signature_tmp_bytes(p),sdith_verify_tmp_bytes(p)});
    a.parameters=p; a.keygen=keygen; a.sign=sign; a.verify=verify; return &a;
  }
  return nullptr;
}
