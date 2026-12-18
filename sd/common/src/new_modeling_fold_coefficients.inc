#include "new_modeling_kernels.h"
#include <string.h>
/* Matrix folding into fixed public coefficient locations. */
EXPORT void new_modeling_fold_coefficients192(void* out,const void* rows,const void* challenge,
    uint64_t count,uint64_t rowbytes,uint64_t limbs) {
  for(uint64_t i=0;i<count;++i)
    gf192_dot_product_core_pclmul((gf192*)((uint8_t*)out+i*sizeof(gf192)),
        (const uint8_t*)rows+i*rowbytes,sizeof(gf192),(const gf192*)challenge,limbs,0);
}
EXPORT void new_modeling_fold_coefficients192_scattered(void* out,const void* rows,const void* challenge,
    uint64_t count,uint64_t rowbytes,const uint32_t* destinations) {
  for(uint64_t i=0;i<count;++i) {
    uint8_t* dst=(uint8_t*)out+destinations[i];
    gf192_dot_product_core_pclmul((gf192*)dst,(const uint8_t*)rows+i*rowbytes,
        sizeof(gf192),(const gf192*)challenge,3,0);
    memset(dst+24,0,8);
  }
}

