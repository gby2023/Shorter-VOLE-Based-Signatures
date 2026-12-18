/* Test-only address oracles. Never linked into vole or bench_sdith.
 * These preserve the old field/address basis checks using the original public
 * SDitH entries after removing private batch adapters from production. */
#include <string.h>
#include "vole_private.h"

typedef void (*public_acc)(flambda_t*,const flambda_t*,uint64_t,
                           const flambda_t*,uint64_t);

static void address_oracle(void* coefficients,const void* tag,
    const uint16_t* destinations,const uint16_t* sources,uint64_t count,
    uint64_t stride,uint64_t bytes,public_acc accumulate) {
  uint8_t* c=(uint8_t*)coefficients;
  for(uint64_t i=0;i<count;++i)
    accumulate(c+destinations[i]*stride,tag,bytes,c+sources[i]*stride,1);
}

EXPORT void new_modeling_test_gf128_horner_offsets_pclmul(void* coefficients,const void* tag,
    const uint16_t* destinations,const uint16_t* sources,uint64_t count) {
  address_oracle(coefficients,tag,destinations,sources,count,1,16,
      gf128_flambda_dot_product_acc_pclmul);
}

EXPORT void new_modeling_test_gf256_horner_offsets_pclmul(void* coefficients,const void* tag,
    const uint16_t* destinations,const uint16_t* sources,uint64_t count) {
  address_oracle(coefficients,tag,destinations,sources,count,1,32,
      gf256_flambda_dot_product_acc_pclmul);
}

EXPORT void new_modeling_test_gf192_horner_indexed_pclmul(void* coefficients,const void* tag,
    const uint16_t* destinations,const uint16_t* sources,uint64_t count,uint64_t stride) {
  address_oracle(coefficients,tag,destinations,sources,count,stride,24,
      gf192_flambda_dot_product_acc_pclmul);
}

EXPORT void new_modeling_test_gf192_horner_offsets_pclmul(void* coefficients,const void* tag,
    const uint16_t* destinations,const uint16_t* sources,uint64_t count) {
  address_oracle(coefficients,tag,destinations,sources,count,1,24,
      gf192_flambda_dot_product_acc_pclmul);
}

EXPORT void new_modeling_test_gf192_horner_disjoint_offsets_pclmul(void* coefficients,const void* tag,
    const uint16_t* destinations,const uint16_t* sources,uint64_t count) {
  uint8_t* c=(uint8_t*)coefficients;
  uint64_t i=0;
  for(;i+1<count;i+=2) {
    gf192 pair[2];
    gf192_flambda_dot_product_pclmul(pair,tag,c+sources[i],1);
    gf192_flambda_dot_product_pclmul(pair+1,tag,c+sources[i+1],1);
    gf192_flambda_sum_ref(c+destinations[i],c+destinations[i],pair);
    gf192_flambda_sum_ref(c+destinations[i+1],c+destinations[i+1],pair+1);
    memset(pair,0,sizeof(pair));
    __asm__ volatile(""::"r"(pair):"memory");
  }
  if(i<count)address_oracle(c,tag,destinations+i,sources+i,1,1,24,
      gf192_flambda_dot_product_acc_pclmul);
}
