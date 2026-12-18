#include "new_modeling_relation.h"
#include "new_modeling_profile.h"
#include "sdith_prng.h"
#include "vole_private.h"
#include "new_modeling_kernels.h"
#include "sdith_prng_private.h"
#include "../lib/aes/rijndael256_ctrle.h"
#include "../lib/aes/aes128_ctrle.h"
#include "testlib/testlib.h"
#include "new_modeling_timer.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

/* Test-only address oracles. */
EXPORT void new_modeling_test_gf128_horner_offsets_pclmul(void* coefficients,const void* tag,
    const uint16_t* destinations,const uint16_t* sources,uint64_t count);
EXPORT void new_modeling_test_gf192_horner_indexed_pclmul(void* coefficients,const void* tag,
    const uint16_t* destinations,const uint16_t* sources,uint64_t count,uint64_t stride);
EXPORT void new_modeling_test_gf192_horner_offsets_pclmul(void* coefficients,const void* tag,
    const uint16_t* destinations,const uint16_t* sources,uint64_t count);
EXPORT void new_modeling_test_gf192_horner_disjoint_offsets_pclmul(void* coefficients,const void* tag,
    const uint16_t* destinations,const uint16_t* sources,uint64_t count);
EXPORT void new_modeling_test_gf256_horner_offsets_pclmul(void* coefficients,const void* tag,
    const uint16_t* destinations,const uint16_t* sources,uint64_t count);

namespace {
struct buffer {
  uint8_t* data;
  size_t size;
  explicit buffer(size_t n) : data(nullptr), size(n) {
    void* p = my_aligned_alloc(32, std::max(size_t(32), n));
    if (!p) throw std::bad_alloc();
    data = static_cast<uint8_t*>(p);
    memset(data, 0, n);
  }
  ~buffer() { memset(data, 0, size); my_aligned_free(data); }
  buffer(const buffer&) = delete;
};
void require(bool condition, const char* message) {
  if (!condition) throw std::runtime_error(message);
}
struct instance { const char* name; const signature_parameters* p; };
const instance sd_instances[] = {
  {"NEW_MODELING_CAT1_SHORT", &NEW_MODELING_CAT1_SHORT_PARAMETERS}, {"NEW_MODELING_CAT1_FAST", &NEW_MODELING_CAT1_FAST_PARAMETERS},
  {"NEW_MODELING_CAT3_SHORT", &NEW_MODELING_CAT3_SHORT_PARAMETERS}, {"NEW_MODELING_CAT3_FAST", &NEW_MODELING_CAT3_FAST_PARAMETERS},
  {"NEW_MODELING_CAT5_SHORT", &NEW_MODELING_CAT5_SHORT_PARAMETERS}, {"NEW_MODELING_CAT5_FAST", &NEW_MODELING_CAT5_FAST_PARAMETERS},
  {"NEW_MODELING_CAT3_D3_SHORT", &NEW_MODELING_CAT3_D3_SHORT_PARAMETERS}, {"NEW_MODELING_CAT3_D3_FAST", &NEW_MODELING_CAT3_D3_FAST_PARAMETERS}
};
const instance upstream[] = {
  {"CAT1_SHORT", &CAT1_SHORT_PARAMETERS}, {"CAT1_FAST", &CAT1_FAST_PARAMETERS},
  {"CAT1_SHORT_CIPHERPOW", &CAT1_SHORT_CIPHERPOW_PARAMETERS}, {"CAT1_FAST_CIPHERPOW", &CAT1_FAST_CIPHERPOW_PARAMETERS},
  {"CAT3_SHORT", &CAT3_SHORT_PARAMETERS}, {"CAT3_FAST", &CAT3_FAST_PARAMETERS},
  {"CAT3_SHORT_CIPHERPOW", &CAT3_SHORT_CIPHERPOW_PARAMETERS}, {"CAT3_FAST_CIPHERPOW", &CAT3_FAST_CIPHERPOW_PARAMETERS},
  {"CAT5_SHORT", &CAT5_SHORT_PARAMETERS}, {"CAT5_FAST", &CAT5_FAST_PARAMETERS},
  {"CAT5_SHORT_CIPHERPOW", &CAT5_SHORT_CIPHERPOW_PARAMETERS}, {"CAT5_FAST_CIPHERPOW", &CAT5_FAST_CIPHERPOW_PARAMETERS}
};
std::string digest(const uint8_t* data, size_t size) {
  uint8_t hash[32];
  xof_ctx ctx;
  xof_init_and_seed_shake128(&ctx, data, size);
  xof_finalize_and_output_shake128(&ctx, hash, sizeof(hash));
  static const char hex[] = "0123456789abcdef";
  std::string out;
  for (auto byte : hash) { out += hex[byte >> 4]; out += hex[byte & 15]; }
  return out;
}
void native_field_certificate() {
  for(const auto& item:{sd_instances[0],sd_instances[2],sd_instances[4]}) {
    const size_t bits=item.p->lambda,bytes=bits/8;
    vole_parameters ref,native;
    vole_parameters_init_with_variant_ref(&ref,bits,item.p->tau,item.p->kappa,item.p->proofow_variant);
    vole_parameters_init_with_variant(&native,bits,item.p->tau,item.p->kappa,item.p->proofow_variant);
    alignas(32) std::array<uint8_t,32> a{},b{},actual{},expected{};
    for(size_t i=0;i<bits;++i) {
      a.fill(0);a[i/8]=uint8_t(1u<<(i%8));
      for(size_t j=0;j<bits;++j) {
        b.fill(0);b[j/8]=uint8_t(1u<<(j%8));
        native.flambda_product(actual.data(),a.data(),b.data());
        ref.flambda_product(expected.data(),a.data(),b.data());
        require(!memcmp(actual.data(),expected.data(),bytes),"native bilinear basis certificate failed");
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
        if(bits==128) {
          const uint16_t destination=0,source=64;
          alignas(32) std::array<uint8_t,96> fields;
          fields.fill(0xa5);memset(fields.data(),0,16);memcpy(fields.data()+64,a.data(),16);
          new_modeling_test_gf128_horner_offsets_pclmul(fields.data(),b.data(),&destination,&source,1);
          require(!memcmp(fields.data(),expected.data(),16)&&!memcmp(fields.data()+64,a.data(),16),
              "GF128 packed offset basis certificate failed");
          require(std::all_of(fields.begin()+16,fields.begin()+64,[](uint8_t x){return x==0xa5;})&&
              std::all_of(fields.begin()+80,fields.end(),[](uint8_t x){return x==0xa5;}),
              "GF128 packed offset changed another lane");
          new_modeling_test_gf128_horner_offsets_pclmul(fields.data(),b.data(),&destination,&source,1);
          require(std::all_of(fields.begin(),fields.begin()+16,[](uint8_t x){return x==0;}),
              "GF128 packed offset accumulation failed");
          if(j==0) {
            fields.fill(0xa5);memcpy(fields.data(),a.data(),16);memset(fields.data()+64,0,16);
            alignas(32) std::array<uint8_t,16> zero{};
            new_modeling_test_gf128_horner_offsets_pclmul(fields.data(),zero.data(),&destination,&source,1);
            require(!memcmp(fields.data(),a.data(),16),"GF128 packed offset linear basis failed");
          }
        }
        if(bits==256) {
          for(size_t stride:{size_t{32},size_t{64}}) {
            const uint16_t offset=uint16_t(stride),destination=0;
            alignas(32) std::array<uint8_t,96> coefficients{};
            memcpy(coefficients.data()+stride,a.data(),bytes);
            new_modeling_indexed_dot256(actual.data(),coefficients.data(),&offset,b.data(),1);
            require(!memcmp(actual.data(),expected.data(),bytes),"GF256 offset basis product failed");
            new_modeling_test_gf256_horner_offsets_pclmul(coefficients.data(),b.data(),&destination,&offset,1);
            require(!memcmp(coefficients.data(),expected.data(),bytes),"GF256 offset Horner basis failed");
            new_modeling_test_gf256_horner_offsets_pclmul(coefficients.data(),b.data(),&destination,&offset,1);
            require(std::all_of(coefficients.begin(),coefficients.begin()+bytes,[](uint8_t x){return x==0;}),
                "GF256 offset Horner accumulation failed");
          }
        }
        if(bits==192) {
          const uint16_t pair_destinations[2]={0,64},pair_sources[2]={32,96};
          for(size_t selected=0;selected<2;++selected) {
            alignas(32) std::array<uint8_t,128> fields;
            fields.fill(0xa5);
            for(size_t k=0;k<4;++k)memset(fields.data()+32*k,0,24);
            memcpy(fields.data()+pair_sources[selected],a.data(),24);
            new_modeling_test_gf192_horner_disjoint_offsets_pclmul(fields.data(),b.data(),pair_destinations,pair_sources,2);
            alignas(32) std::array<uint8_t,24> zero{};
            for(size_t k=0;k<2;++k) {
              require(!memcmp(fields.data()+pair_destinations[k],k==selected?expected.data():zero.data(),24),
                  "GF192 scalar pipeline bilinear certificate failed");
              require(!memcmp(fields.data()+pair_sources[k],k==selected?a.data():zero.data(),24),
                  "GF192 scalar pipeline changed a source");
            }
            for(size_t k=0;k<4;++k)require(std::all_of(fields.begin()+32*k+24,fields.begin()+32*k+32,
                [](uint8_t x){return x==0xa5;}),"GF192 scalar pipeline changed padding");
            new_modeling_test_gf192_horner_disjoint_offsets_pclmul(fields.data(),b.data(),pair_destinations,pair_sources,2);
            for(size_t k=0;k<2;++k)require(!memcmp(fields.data()+pair_destinations[k],zero.data(),24),
                "GF192 scalar pipeline accumulation failed");
            if(j==0) {
              for(size_t k=0;k<4;++k)memset(fields.data()+32*k,0,24);
              memcpy(fields.data()+pair_destinations[selected],a.data(),24);
              new_modeling_test_gf192_horner_disjoint_offsets_pclmul(fields.data(),zero.data(),pair_destinations,pair_sources,2);
              for(size_t k=0;k<2;++k)require(!memcmp(fields.data()+pair_destinations[k],k==selected?a.data():zero.data(),24),
                  "GF192 scalar pipeline linear certificate failed");
            }
          }
          // Bilinearity plus every basis pair in the complete3/4-limb
          // spaces proves equality globally, including off-diagonal zeros.
          for(size_t limbs:{size_t{3},size_t{4}}) {
            alignas(32) std::array<uint8_t,96> row{},weights{};
            alignas(32) std::array<uint8_t,24> zero{};
            for(size_t r=0;r<limbs;++r) {
              row.fill(0);memcpy(row.data()+r*bytes,a.data(),bytes);
              for(size_t w=0;w<limbs;++w) {
                weights.fill(0);memcpy(weights.data()+w*bytes,b.data(),bytes);
                new_modeling_fold_coefficients192(actual.data(),row.data(),weights.data(),1,96,limbs);
                const auto* want=r==w?expected.data():zero.data();
                require(!memcmp(actual.data(),want,bytes),"GF192 complete matrix bilinear basis failed");
                if(limbs==3) {
                  const uint32_t destination=32;
                  alignas(32) std::array<uint8_t,96> scattered;
                  scattered.fill(0xa5);
                  new_modeling_fold_coefficients192_scattered(scattered.data(),row.data(),weights.data(),1,96,&destination);
                  require(!memcmp(scattered.data()+32,want,24),"GF192 scattered complete bilinear basis failed");
                  require(std::all_of(scattered.begin()+56,scattered.begin()+64,[](uint8_t x){return x==0;}),
                      "GF192 scattered padding is nonzero");
                  require(std::all_of(scattered.begin(),scattered.begin()+32,[](uint8_t x){return x==0xa5;})&&
                      std::all_of(scattered.begin()+64,scattered.end(),[](uint8_t x){return x==0xa5;}),
                      "GF192 scattered output guard changed");
                }
              }
            }
          }
          const uint16_t destination=0,source=1;
          for(size_t stride:{size_t{24},size_t{32}}) {
            alignas(32) std::array<uint8_t,64> fields{};
            memcpy(fields.data()+stride,a.data(),bytes);
            new_modeling_test_gf192_horner_indexed_pclmul(fields.data(),b.data(),&destination,&source,1,stride);
            require(!memcmp(fields.data(),expected.data(),bytes),"prepared GF192 basis product failed");
            // A second identical edge cancels the first product over F2.
            new_modeling_test_gf192_horner_indexed_pclmul(fields.data(),b.data(),&destination,&source,1,stride);
            require(std::all_of(fields.begin(),fields.begin()+bytes,[](uint8_t x){return x==0;}),
                "prepared GF192 accumulation failed");
            const uint16_t source_offset=uint16_t(stride);
            new_modeling_test_gf192_horner_offsets_pclmul(fields.data(),b.data(),&destination,&source_offset,1);
            require(!memcmp(fields.data(),expected.data(),bytes),"GF192 byte-offset basis failed");
            new_modeling_test_gf192_horner_offsets_pclmul(fields.data(),b.data(),&destination,&source_offset,1);
            require(std::all_of(fields.begin(),fields.begin()+bytes,[](uint8_t x){return x==0;}),
                "GF192 byte-offset accumulation failed");
          }
        }
#endif
      }
    }
    alignas(32) std::array<uint8_t,330*32> x{},y{};
    for(size_t j=0;j<330*bytes;++j){x[j]=uint8_t(j*17+5);y[j]=uint8_t(j*31+7);}
    for(size_t count:{size_t{1},size_t{10},size_t{11},size_t{12},size_t{45},size_t{55},
        size_t{66},size_t{120},size_t{165},size_t{210},size_t{220},size_t{330}}) {
      native.flambda_dot_product(actual.data(),x.data(),y.data(),count);
      ref.flambda_dot_product(expected.data(),x.data(),y.data(),count);
      require(!memcmp(actual.data(),expected.data(),bytes),"native degree-bucket dot certificate failed");
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
      if(bits==256) {
        alignas(32) std::array<uint8_t,330*32> gathered{};
        alignas(32) std::array<uint8_t,330*64> packed{};
        std::array<uint16_t,330> offsets32{},offsets64{};
        for(size_t j=0;j<330;++j)memcpy(packed.data()+j*64,x.data()+j*32,bytes);
        for(size_t j=0;j<count;++j) {
          const size_t rank=(7*j+3)%330;
          offsets32[j]=uint16_t(rank*32);offsets64[j]=uint16_t(rank*64);
          memcpy(gathered.data()+j*bytes,x.data()+rank*bytes,bytes);
        }
        ref.flambda_dot_product(expected.data(),gathered.data(),y.data(),count);
        new_modeling_indexed_dot256(actual.data(),x.data(),offsets32.data(),y.data(),count);
        require(!memcmp(actual.data(),expected.data(),bytes),"GF256 offset degree dot failed");
        new_modeling_indexed_dot256(actual.data(),packed.data(),offsets64.data(),y.data(),count);
        require(!memcmp(actual.data(),expected.data(),bytes),"GF256 packed degree dot failed");
      }
#endif
    }
    if(bits==192)puts("PASS GF192 matrix full bilinear spaces pairs=921600");
    printf("PASS native-bilinear-basis GF%zu\n",bits);
  }
}

void smoke() {
  native_field_certificate();
  const std::array<size_t, 8> expected_sig = {3479,4518,7974,10042,14204,17668,7991,10069};
  const char* messages[] = {"empty", "zeros256", "inc999"};
  for (const auto& item : upstream) {
    const auto* p = item.p;
    std::ifstream golden(std::string(SDITH_KAT_ROOT) + "/SDITH_" + item.name + "/mini_kat.shake128");
    require(bool(golden), "missing upstream mini-KAT");
    std::string label, expected;
    while (golden >> label >> expected) {
      std::vector<uint8_t> message(label == "empty" ? 0 : label == "zeros256" ? 256 : 999);
      if (label == "inc999") for (size_t j = 0; j < message.size(); ++j) message[j] = uint8_t(j + 1);
      buffer entropy(sdith_keygen_entropy_bytes(p)), signing(sdith_signature_entropy_bytes(p));
      for (size_t j = 0; j < entropy.size; ++j) entropy.data[j] = uint8_t(j);
      for (size_t j = 0; j < signing.size; ++j) signing.data[j] = uint8_t(j);
      buffer sk(sdith_secret_key_bytes(p)), pk(sdith_public_key_bytes(p)), sig(sdith_signature_bytes(p));
      buffer keytmp(sdith_keygen_tmp_bytes(p)), sigtmp(sdith_signature_tmp_bytes(p));
      sdith_keygen(p, sk.data, pk.data, entropy.data, keytmp.data);
      sdith_sign(p, sig.data, message.data(), message.size(), sk.data, signing.data, sigtmp.data);
      require(digest(sig.data, sig.size) == expected, "upstream mini-KAT changed");
    }
    printf("PASS upstream-mini-KAT %s\n", item.name);
    fflush(stdout);
  }
  for (size_t k = 0; k < std::size(sd_instances); ++k) {
    const auto& item = sd_instances[k];
    const auto* p = item.p;
    require(new_modeling_arithmetic_check(p), "model Taylor/monomial/Horner identity failed");
    require(sdith_signature_bytes(p) == expected_sig[k], "unexpected SD signature length");
    buffer entropy(sdith_keygen_entropy_bytes(p)), signing(sdith_signature_entropy_bytes(p));
    for (size_t j = 0; j < entropy.size; ++j) entropy.data[j] = uint8_t(j + 3);
    for (size_t j = 0; j < signing.size; ++j) signing.data[j] = uint8_t(2 * j + 1);
    buffer sk(sdith_secret_key_bytes(p)), pk(sdith_public_key_bytes(p)), sig(sdith_signature_bytes(p));
    buffer keytmp(sdith_keygen_tmp_bytes(p)), sigtmp(sdith_signature_tmp_bytes(p)), vertmp(sdith_verify_tmp_bytes(p));
    sdith_keygen(p, sk.data, pk.data, entropy.data, keytmp.data);
    for (const auto* label : messages) {
      std::vector<uint8_t> message(strcmp(label,"empty") == 0 ? 0 : strcmp(label,"zeros256") == 0 ? 256 : 999);
      if (strcmp(label,"inc999") == 0) for (size_t j = 0; j < message.size(); ++j) message[j] = uint8_t(j + 1);
      sdith_sign(p, sig.data, message.data(), message.size(), sk.data, signing.data, sigtmp.data);
      require(sdith_verify(p, sig.data, message.data(), message.size(), pk.data, vertmp.data), "SD round trip failed");
      const std::string original = digest(sig.data, sig.size);
      sdith_sign(p, sig.data, message.data(), message.size(), sk.data, signing.data, sigtmp.data);
      require(digest(sig.data, sig.size) == original, "SD deterministic vector changed");
      std::vector<uint8_t> wrong = message;
      wrong.push_back(0x5a);
      require(!sdith_verify(p, sig.data, wrong.data(), wrong.size(), pk.data, vertmp.data), "accepted wrong message");
      sig.data[sig.size - 1] ^= 1;
      require(!sdith_verify(p, sig.data, message.data(), message.size(), pk.data, vertmp.data), "accepted changed proof");
      sig.data[sig.size - 1] ^= 1;
      pk.data[pk.size - 1] ^= 1;
      require(!sdith_verify(p, sig.data, message.data(), message.size(), pk.data, vertmp.data), "accepted wrong public key");
      pk.data[pk.size - 1] ^= 1;
      printf("PASS %s %s pk=%zu sk=%zu sig=%zu shake128_256=%s\n", item.name, label, pk.size, sk.size, sig.size, original.c_str());
      fflush(stdout);
    }
  }
}
void profile() {
#ifndef NEW_MODELING_ENABLE_PROFILE
  throw std::runtime_error("configure with -DNEW_MODELING_ENABLE_PROFILE=ON");
#else
  const char* names[] = {"commit","correlation","relation","open","matrix","reconstruction","membership","taylor","monomial_dot","horner"};
  std::vector<instance> sets;
  for (const auto& item : upstream) if (!strstr(item.name,"CIPHERPOW")) sets.push_back(item);
  sets.insert(sets.end(),std::begin(sd_instances),std::end(sd_instances));
  puts("instance,operation,stage,samples,mean_ms");
  for (const auto& item : sets) {
    const auto* p=item.p;
    buffer entropy(sdith_keygen_entropy_bytes(p)), signing(sdith_signature_entropy_bytes(p));
    for(size_t j=0;j<entropy.size;++j) entropy.data[j]=uint8_t(j+3);
    for(size_t j=0;j<signing.size;++j) signing.data[j]=uint8_t(2*j+1);
    buffer sk(sdith_secret_key_bytes(p)),pk(sdith_public_key_bytes(p)),sig(sdith_signature_bytes(p));
    buffer kt(sdith_keygen_tmp_bytes(p)),st(sdith_signature_tmp_bytes(p)),vt(sdith_verify_tmp_bytes(p));
    const uint8_t message[]="SDitH-v3 SD fixed benchmark";
    sdith_keygen(p,sk.data,pk.data,entropy.data,kt.data);
    signing.data[0]=0;
    sdith_sign(p,sig.data,message,sizeof(message)-1,sk.data,signing.data,st.data);
    require(sdith_verify(p,sig.data,message,sizeof(message)-1,pk.data,vt.data),"profile warmup failed");
    new_modeling_profile_reset();
    double totals[2]={};
    for(size_t j=1;j<=100;++j) {
      signing.data[0]=uint8_t(j);
      const double a=get_time();
      sdith_sign(p,sig.data,message,sizeof(message)-1,sk.data,signing.data,st.data);
      const double b=get_time();
      const auto ok=sdith_verify(p,sig.data,message,sizeof(message)-1,pk.data,vt.data);
      const double c=get_time();
      require(ok,"profile signature failed");
      totals[0]+=(b-a)*1000;totals[1]+=(c-b)*1000;
    }
    uint64_t times[2*NEW_MODELING_PROFILE_STAGE_COUNT];new_modeling_profile_snapshot(times);
    for(unsigned op=0;op<2;++op) {
      const char* operation=op==NEW_MODELING_PROFILE_SIGN?"sign":"verify";
      for(unsigned stage=0;stage<NEW_MODELING_PROFILE_STAGE_COUNT;++stage)
        printf("%s,%s,%s,100,%.6f\n",item.name,operation,names[stage],times[op*NEW_MODELING_PROFILE_STAGE_COUNT+stage]/100000000.0);
      printf("%s,%s,observed_total,100,%.6f\n",item.name,operation,totals[op]/100);
    }
    fflush(stdout);
  }
#endif
}

void benchmark() {
  // Fixed 100 measurements per operation and parameter set, one warm-up.
  // Pin the process externally when using this component benchmark.
  std::vector<instance> sets;
  for (const auto& item : upstream) if (!strstr(item.name,"CIPHERPOW")) sets.push_back(item);
  sets.insert(sets.end(), std::begin(sd_instances), std::end(sd_instances));
  puts("instance,pk_bytes,sk_bytes,sig_bytes,samples,keygen_ms,sign_ms,verify_ms");
  for (const auto& item : sets) {
    const auto* p = item.p;
    buffer entropy(sdith_keygen_entropy_bytes(p)), signing(sdith_signature_entropy_bytes(p));
    for (size_t j = 0; j < entropy.size; ++j) entropy.data[j] = uint8_t(j + 3);
    for (size_t j = 0; j < signing.size; ++j) signing.data[j] = uint8_t(2 * j + 1);
    buffer sk(sdith_secret_key_bytes(p)), pk(sdith_public_key_bytes(p)), sig(sdith_signature_bytes(p));
    buffer kt(sdith_keygen_tmp_bytes(p)), st(sdith_signature_tmp_bytes(p)), vt(sdith_verify_tmp_bytes(p));
    const uint8_t message[] = "SDitH-v3 SD fixed benchmark";
    std::array<double,3> totals = {};
    for (size_t j = 0; j <= 100; ++j) {
      // Vary public fixture entropy to include normal PoW variation; every run is reproducible.
      signing.data[0] = uint8_t(j);
      const double a=get_time(); sdith_keygen(p,sk.data,pk.data,entropy.data,kt.data);
      const double b=get_time(); sdith_sign(p,sig.data,message,sizeof(message)-1,sk.data,signing.data,st.data);
      const double c=get_time(); const auto ok=sdith_verify(p,sig.data,message,sizeof(message)-1,pk.data,vt.data);
      const double d=get_time(); require(ok,"benchmark signature failed");
      if (j) {
        totals[0] += (b-a)*1000;
        totals[1] += (c-b)*1000;
        totals[2] += (d-c)*1000;
      }
    }
    printf("%s,%zu,%zu,%zu,100,%.6f,%.6f,%.6f\n",item.name,pk.size,sk.size,sig.size,totals[0]/100,totals[1]/100,totals[2]/100);
    fflush(stdout);
  }
}
} // namespace
int main(int argc,char** argv) {
  try {
    if(argc==2 && !strcmp(argv[1],"--bench")) benchmark();
    else if(argc==2 && !strcmp(argv[1],"--profile")) profile();
    else if(argc==1) smoke();
    else throw std::runtime_error("usage: new_modeling_check [--bench|--profile|--matrix]");
    return 0;
  } catch(const std::exception& e) { fprintf(stderr,"FAIL: %s\n",e.what()); return 1; }
}
