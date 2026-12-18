// Mark inputs as undefined so Memcheck flags branches and memory
// addresses that depend on their values.
#include "new_modeling_relation.h"
#include "sdith_prng.h"
#include "vole_private.h"
#include "new_modeling_kernels.h"
#include "../lib/aes/rijndael256_ctrle.h"
#include <valgrind/memcheck.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <stdexcept>

struct aligned_buffer {
  uint8_t* data=nullptr;
  size_t size;
  explicit aligned_buffer(size_t n):size(n) {
    void* p=nullptr;
    if(posix_memalign(&p,32,std::max(size_t{32},n)))throw std::bad_alloc();
    data=static_cast<uint8_t*>(p);memset(data,0,n);
  }
  ~aligned_buffer(){free(data);}
  aligned_buffer(const aligned_buffer&)=delete;
};
static void fill(aligned_buffer& b) {
  for(size_t i=0;i<b.size;++i)b.data[i]=static_cast<uint8_t>(rand());
}
static void poison(aligned_buffer& b){VALGRIND_MAKE_MEM_UNDEFINED(b.data,b.size);}
static void define(aligned_buffer& b){VALGRIND_MAKE_MEM_DEFINED(b.data,b.size);}

static void native_rng_ct(const signature_parameters* p,const char* name,
    const uint8_t* seed) {
  extended_parameters_t par;compute_extended_parameters(&par,p);
  const auto expected_rng=vole_rng_ext_cat3_rijndael256_ctrle_avx2;
  const size_t expected_bytes=p->encoding_eta?192:224;
  if(par.Lslice!=expected_bytes || par.vole_params.vole_extseed_rng!=expected_rng)
    throw std::runtime_error("actual fixed-size VOLE backend required");
  aligned_buffer round_keys(RIJNDAEL256_RK_BYTES),salt(24),out(expected_bytes+32);
  extend_leaf_seed_cat3_rijndael256_avx2(round_keys.data,seed);
  memset(out.data,0xa5,out.size);
  const auto before_rng=VALGRIND_COUNT_ERRORS;
  // Mark the expanded key as secret, leaving the salt and counter public.
  poison(round_keys);
  par.vole_params.vole_extseed_rng(out.data,par.Lslice,salt.data,
      round_keys.data,p->tau-1);
  define(round_keys);define(out);
  if(VALGRIND_COUNT_ERRORS!=before_rng)throw std::runtime_error("VOLE RNG CT gate failed");
  if(!std::all_of(out.data+expected_bytes,out.data+out.size,
      [](uint8_t x){return x==0xa5;}))throw std::runtime_error("VOLE RNG guard changed");
  printf("PASS CT vole-rng %s\n",name);fflush(stdout);
}

static void native_standard_matrix_ct(const signature_parameters* p,const char* name) {
  extended_parameters_t par;compute_extended_parameters(&par,p);
  const auto& vp=par.vole_params;
  const auto expected=p->lambda==192?matrix_rng_rows_times_chall_rijndael256_cat3_avx:
      matrix_rng_rows_times_chall_rijndael256_cat5_avx;
  if(p->encoding_eta||vp.matrix_prg.matrix_rng_rows_times_chall!=expected||par.rsd_codim_limbs!=4)
    throw std::runtime_error("actual standard four-limb native matrix backend required");
  const size_t bytes=par.lambda_bytes,ncols=par.rsd_n-par.rsd_codim;
  aligned_buffer seed(bytes),challenge(par.rsd_codim_limbs*bytes);
  aligned_buffer prepared(((par.rsd_codim+63)/64)*bytes),out(ncols*bytes+32);
  fill(seed);fill(challenge);memset(out.data,0xa5,out.size);
  matrix_rng_t rng;vp.matrix_prg.matrix_rng_init(&rng,seed.data,par.rsd_codim);
  const auto before=VALGRIND_COUNT_ERRORS;
  poison(challenge);
  vp.matrix_prg.matrix_rng_preprocess_chall(&rng,prepared.data,challenge.data);
  vp.matrix_prg.matrix_rng_rows_times_chall(&rng,out.data,prepared.data,0,ncols);
  define(challenge);define(prepared);define(out);
  if(VALGRIND_COUNT_ERRORS!=before)throw std::runtime_error("standard matrix CT gate failed");
  if(!std::all_of(out.data+ncols*bytes,out.data+out.size,
      [](uint8_t x){return x==0xa5;}))throw std::runtime_error("standard matrix guard changed");
  printf("PASS CT matrix %s\n",name);fflush(stdout);
}

int main() {
  try {
    if(!RUNNING_ON_VALGRIND)throw std::runtime_error("run this gate under Valgrind");
    const signature_parameters* sets[]={&NEW_MODELING_CAT1_SHORT_PARAMETERS,&NEW_MODELING_CAT1_FAST_PARAMETERS,
        &NEW_MODELING_CAT3_SHORT_PARAMETERS,&NEW_MODELING_CAT3_FAST_PARAMETERS,
        &NEW_MODELING_CAT5_SHORT_PARAMETERS,&NEW_MODELING_CAT5_FAST_PARAMETERS,
        &NEW_MODELING_CAT3_D3_SHORT_PARAMETERS,&NEW_MODELING_CAT3_D3_FAST_PARAMETERS};
    const char* names[]={"L1-short","L1-fast","L3-short","L3-fast","L5-short","L5-fast","L3-d3-short","L3-d3-fast"};
    srand(1); // Reproducible runtime values, opaque to the optimizing compiler.
    for(size_t index=0;index<std::size(sets);++index) {
      const auto* p=sets[index];const size_t bytes=p->lambda/8;
      vole_parameters vp;
      vole_parameters_init_with_variant(&vp,p->lambda,p->tau,p->kappa,p->proofow_variant);
      if(vp.ct.mask_eq!=mask_eq_ct_avx)throw std::runtime_error("native hardened backend required");
      const size_t limbs=(p->rsd_codim+p->lambda-1)/p->lambda;
      aligned_buffer seed(bytes),y(p->rsd_codim/8),challenge(limbs*bytes),folded_y(bytes);
      aligned_buffer h(p->rsd_n*bytes),weights(p->rsd_w*new_modeling_memberships(p->encoding_eta)*bytes);
      aligned_buffer inputs(2*p->rsd_w*p->encoding_eta*bytes);
      aligned_buffer result((p->encoding_degree+1)*bytes),scratch(new_modeling_tmp_bytes(p));
      fill(seed);fill(y);fill(challenge);fill(weights);fill(inputs);
      for(size_t i=0;i<p->rsd_w*p->encoding_eta;++i) {
        const uint8_t bit=inputs.data[2*i*bytes]&1;
        memset(inputs.data+2*i*bytes,0,bytes);inputs.data[2*i*bytes]=bit;
      }

      const auto before_matrix=VALGRIND_COUNT_ERRORS;
      // Treat the challenge as secret and the matrix seed as public.
      poison(challenge);
      new_modeling_fold_matrix(p,&vp,h.data,folded_y.data,challenge.data,seed.data,y.data);
      define(challenge);define(h);define(folded_y);
      if(VALGRIND_COUNT_ERRORS!=before_matrix)throw std::runtime_error("matrix CT gate failed");
      printf("PASS CT matrix %s\n",names[index]);fflush(stdout);

      const auto before_model=VALGRIND_COUNT_ERRORS;
      poison(inputs);poison(h);poison(weights);
      new_modeling_prove_relation(p,&vp,result.data,inputs.data,h.data,weights.data,scratch.data);
      define(inputs);define(h);define(weights);define(result);define(scratch);
      if(VALGRIND_COUNT_ERRORS!=before_model)throw std::runtime_error("prover CT gate failed");
      printf("PASS CT prover %s\n",names[index]);fflush(stdout);

      const auto before_verifier=VALGRIND_COUNT_ERRORS;
      memset(result.data,0,result.size);
      poison(inputs);poison(h);poison(weights);
      new_modeling_verify_relation(p,&vp,result.data,inputs.data,h.data,weights.data,scratch.data);
      define(inputs);define(h);define(weights);define(result);define(scratch);
      if(VALGRIND_COUNT_ERRORS!=before_verifier)throw std::runtime_error("verifier CT gate failed");
      printf("PASS CT verifier %s\n",names[index]);fflush(stdout);

      if(p->encoding_eta==11) {
        if(vp.matrix_prg.matrix_rng_rows_times_chall!=matrix_rng_rows_times_chall_rijndael256_cat3_avx||
            vp.flambda_dot_product!=gf192_flambda_dot_product_pclmul||vp.bitvec_xor_to!=bitvec_xor_to_avx2)
          throw std::runtime_error("actual scattered native SD L3 entry required");
        const size_t capacity=new_modeling_fold_relation_tmp_bytes(p);
        aligned_buffer folded(capacity+33);
        memset(folded.data,0xa5,folded.size);
        const auto guard=[&] {
          if(folded.data[0]!=0xa5||!std::all_of(folded.data+1+capacity,folded.data+folded.size,
              [](uint8_t x){return x==0xa5;}))throw std::runtime_error("scattered workspace guard changed");
        };
        const auto before_scattered=VALGRIND_COUNT_ERRORS;
        poison(challenge);
        new_modeling_fold_for_relation(p,&vp,folded_y.data,challenge.data,seed.data,y.data,folded.data+1);
        define(challenge);define(folded_y);define(folded);guard();
        if(VALGRIND_COUNT_ERRORS!=before_scattered)throw std::runtime_error("scattered matrix CT gate failed");
        printf("PASS CT scattered-matrix %s\n",names[index]);fflush(stdout);
        const auto before_scattered_prover=VALGRIND_COUNT_ERRORS;
        poison(inputs);poison(weights);poison(folded);
        new_modeling_prove_folded_relation(p,&vp,result.data,inputs.data,weights.data,folded.data+1);
        define(inputs);define(weights);define(folded);define(result);guard();
        if(VALGRIND_COUNT_ERRORS!=before_scattered_prover)throw std::runtime_error("scattered prover CT gate failed");
        printf("PASS CT scattered-prover %s\n",names[index]);fflush(stdout);
        new_modeling_fold_for_relation(p,&vp,folded_y.data,challenge.data,seed.data,y.data,folded.data+1);
        const auto before_scattered_verifier=VALGRIND_COUNT_ERRORS;
        poison(inputs);poison(weights);poison(folded);
        new_modeling_verify_folded_relation(p,&vp,result.data,inputs.data,weights.data,folded.data+1);
        define(inputs);define(weights);define(folded);define(result);guard();
        if(VALGRIND_COUNT_ERRORS!=before_scattered_verifier)throw std::runtime_error("scattered verifier CT gate failed");
        printf("PASS CT scattered-verifier %s\n",names[index]);fflush(stdout);
      }

      if(p->lambda==192)native_rng_ct(p,names[index],seed.data);
    }
    aligned_buffer sd_seed(24);fill(sd_seed);
    native_rng_ct(&CAT3_SHORT_PARAMETERS,"SDitH-L3-short",sd_seed.data);
    native_rng_ct(&CAT3_FAST_PARAMETERS,"SDitH-L3-fast",sd_seed.data);
    native_standard_matrix_ct(&CAT3_SHORT_PARAMETERS,"SDitH-L3");
    native_standard_matrix_ct(&CAT5_SHORT_PARAMETERS,"SDitH-L5");
    return 0;
  }catch(const std::exception& e){fprintf(stderr,"FAIL: %s\n",e.what());return 1;}
}
