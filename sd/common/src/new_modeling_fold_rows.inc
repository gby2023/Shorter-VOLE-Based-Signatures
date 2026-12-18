#include "new_modeling_kernels.h"
EXPORT void new_modeling_fold_rows192_avx2(
    const matrix_rng_t* rng,void* dest,const void* prepared,uint64_t first,uint64_t count,
    const uint32_t* destinations) {
  const struct matrix_rng_rijndael256_cat3_t* r=(const struct matrix_rng_rijndael256_cat3_t*)rng;
  const __m128i lmlo=_mm_loadu_si128((const __m128i*)r->last_blk_mask.v8);
  const __m128i lmhi=_mm_loadu_si128((const __m128i*)(r->last_blk_mask.v8+16));
  for(uint64_t i=0;i<count;++i) {
    __m128i row[6];
    uint64_t field[4]={0,0,0,0};
    RIJ256_ROW_GEN(row,r->rk,(first+i)*3,3,lmlo,lmhi);
    GF192_ROW_REDUCE(field,row,prepared,9);
    _mm256_storeu_si256((__m256i*)((uint8_t*)dest+destinations[i]),
        _mm256_loadu_si256((const __m256i*)field));
  }
}
