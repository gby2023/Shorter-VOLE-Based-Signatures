#include "new_modeling_kernels.h"
static __always_inline void new_modeling_indexed_dot256_core(gf256* res, const uint8_t* x, const uint16_t* offsets,
                                                          const gf256* y, const uint64_t size,
                                                          const int accumulate) {
  const __m128i p = _mm_set_epi64x(0, GF256_P);
  // one accumulator per clmul product (10 = 4*(4+1)/2)
  __m128i accD0 = _mm_setzero_si128();   // x0*y0 (deg 0)
  __m128i accD1 = _mm_setzero_si128();   // x1*y1 (deg 2)
  __m128i accD2 = _mm_setzero_si128();   // x2*y2 (deg 4)
  __m128i accD3 = _mm_setzero_si128();   // x3*y3 (deg 6)
  __m128i accP01 = _mm_setzero_si128();  // (x0+x1)*(y0+y1) (deg 1)
  __m128i accP02 = _mm_setzero_si128();  // (x0+x2)*(y0+y2) (deg 2)
  __m128i accP03 = _mm_setzero_si128();  // (x0+x3)*(y0+y3) (deg 3)
  __m128i accP12 = _mm_setzero_si128();  // (x1+x2)*(y1+y2) (deg 3)
  __m128i accP13 = _mm_setzero_si128();  // (x1+x3)*(y1+y3) (deg 4)
  __m128i accP23 = _mm_setzero_si128();  // (x2+x3)*(y2+y3) (deg 5)
  for (uint64_t i = 0; i < size; ++i) {
    const gf256* xi = (const gf256*)(x + offsets[i]);
    __m128i a01 = _mm_loadu_si128((__m128i*)xi);             // (x0,x1)
    __m128i a23 = _mm_loadu_si128((__m128i*)&xi->v64[2]);    // (x2,x3)
    __m128i b01 = _mm_loadu_si128((__m128i*)&y[i]);          // (y0,y1)
    __m128i b23 = _mm_loadu_si128((__m128i*)&y[i].v64[2]);   // (y2,y3)
    __m128i a1 = _mm_srli_si128(a01, 8);                     // (x1,0)
    __m128i a3 = _mm_srli_si128(a23, 8);                     // (x3,0)
    __m128i b1 = _mm_srli_si128(b01, 8);                     // (y1,0)
    __m128i b3 = _mm_srli_si128(b23, 8);                     // (y3,0)
    // pair sums (each in lane 0)
    __m128i sx01 = _mm_xor_si128(a01, a1);   // x0^x1
    __m128i sx23 = _mm_xor_si128(a23, a3);   // x2^x3
    __m128i sx02 = _mm_xor_si128(a01, a23);  // x0^x2
    __m128i sx13 = _mm_xor_si128(a1, a3);    // x1^x3
    __m128i sx03 = _mm_xor_si128(a01, a3);   // x0^x3
    __m128i sx12 = _mm_xor_si128(a1, a23);   // x1^x2
    __m128i sy01 = _mm_xor_si128(b01, b1);   // y0^y1
    __m128i sy23 = _mm_xor_si128(b23, b3);   // y2^y3
    __m128i sy02 = _mm_xor_si128(b01, b23);  // y0^y2
    __m128i sy13 = _mm_xor_si128(b1, b3);    // y1^y3
    __m128i sy03 = _mm_xor_si128(b01, b3);   // y0^y3
    __m128i sy12 = _mm_xor_si128(b1, b23);   // y1^y2
    accD0 = _mm_xor_si128(accD0, _mm_clmulepi64_si128(a01, b01, PCLMUL_LO_X_LO));
    accD1 = _mm_xor_si128(accD1, _mm_clmulepi64_si128(a01, b01, PCLMUL_HI_X_HI));
    accD2 = _mm_xor_si128(accD2, _mm_clmulepi64_si128(a23, b23, PCLMUL_LO_X_LO));
    accD3 = _mm_xor_si128(accD3, _mm_clmulepi64_si128(a23, b23, PCLMUL_HI_X_HI));
    accP01 = _mm_xor_si128(accP01, _mm_clmulepi64_si128(sx01, sy01, PCLMUL_LO_X_LO));
    accP23 = _mm_xor_si128(accP23, _mm_clmulepi64_si128(sx23, sy23, PCLMUL_LO_X_LO));
    accP02 = _mm_xor_si128(accP02, _mm_clmulepi64_si128(sx02, sy02, PCLMUL_LO_X_LO));
    accP13 = _mm_xor_si128(accP13, _mm_clmulepi64_si128(sx13, sy13, PCLMUL_LO_X_LO));
    accP03 = _mm_xor_si128(accP03, _mm_clmulepi64_si128(sx03, sy03, PCLMUL_LO_X_LO));
    accP12 = _mm_xor_si128(accP12, _mm_clmulepi64_si128(sx12, sy12, PCLMUL_LO_X_LO));
  }
  // degree coefficients c0..c6 (same layout as gf256_product_pclmul before condensing)
  __m128i tmp[9];
  tmp[0] = accD0;                                                                      // c0
  tmp[1] = _mm_xor_si128(accP01, _mm_xor_si128(accD0, accD1));                         // c1
  tmp[2] = _mm_xor_si128(accD1, _mm_xor_si128(accP02, _mm_xor_si128(accD0, accD2)));   // c2
  tmp[3] = _mm_xor_si128(_mm_xor_si128(accP03, _mm_xor_si128(accD0, accD3)),
                         _mm_xor_si128(accP12, _mm_xor_si128(accD1, accD2)));          // c3
  tmp[4] = _mm_xor_si128(accD2, _mm_xor_si128(accP13, _mm_xor_si128(accD1, accD3)));   // c4
  tmp[5] = _mm_xor_si128(accP23, _mm_xor_si128(accD2, accD3));                         // c5
  tmp[6] = accD3;                                                                      // c6

  // condense to the 4-register (low||high) representation (from gf256_product_pclmul)
  tmp[7] = _mm_bslli_si128(tmp[1], 8);
  tmp[1] = _mm_bsrli_si128(tmp[1], 8);
  tmp[0] = _mm_xor_si128(tmp[0], tmp[7]);  // tmp0 = c0 + c1L<<64
  tmp[1] = _mm_xor_si128(tmp[1], tmp[2]);  // tmp1 = c2 + c1H
  tmp[7] = _mm_bslli_si128(tmp[3], 8);     // tmp7 = c3L<<64
  tmp[2] = _mm_bsrli_si128(tmp[3], 8);     // tmp2 = c3H
  tmp[1] = _mm_xor_si128(tmp[1], tmp[7]);  // tmp1 = c2 + c1H + c3L<<64
  tmp[2] = _mm_xor_si128(tmp[2], tmp[4]);  // tmp2 = c3H + c4
  tmp[4] = _mm_bslli_si128(tmp[5], 8);     // tmp4 = c5L<<64
  tmp[5] = _mm_bsrli_si128(tmp[5], 8);     // tmp5 = c5H
  tmp[2] = _mm_xor_si128(tmp[2], tmp[4]);  // tmp2 = c3H + c4 + c5L<<64
  tmp[3] = _mm_xor_si128(tmp[6], tmp[5]);  // tmp3 = c6 + c5H

  // single reduction (from gf256_product_pclmul)
  tmp[4] = _mm_clmulepi64_si128(tmp[3], p, PCLMUL_HI_X_LO);
  tmp[4] = _mm_bsrli_si128(tmp[4], 8);
  tmp[2] = _mm_xor_si128(tmp[4], tmp[2]);

  tmp[4] = _mm_clmulepi64_si128(tmp[2], p, PCLMUL_LO_X_LO);  // tmp4 = p * c2L (X^0)
  tmp[5] = _mm_clmulepi64_si128(tmp[2], p, PCLMUL_HI_X_LO);  // tmp5 = p * c2H (X^64)
  tmp[6] = _mm_clmulepi64_si128(tmp[3], p, PCLMUL_LO_X_LO);  // tmp6 = p * c3L (X^128)
  tmp[7] = _mm_clmulepi64_si128(tmp[3], p, PCLMUL_HI_X_LO);  // tmp7 = p * c3H (X^192)
  tmp[0] = _mm_xor_si128(tmp[0], tmp[4]);                    // reduce LOW first step
  tmp[1] = _mm_xor_si128(tmp[1], tmp[6]);                    // reduce HIGH first step
  tmp[2] = _mm_bslli_si128(tmp[5], 8);
  tmp[3] = _mm_bsrli_si128(tmp[5], 8);
  tmp[4] = _mm_bslli_si128(tmp[7], 8);
  tmp[0] = _mm_xor_si128(tmp[0], tmp[2]);  // final LOW reduction
  tmp[1] = _mm_xor_si128(tmp[1], tmp[3]);  // HIGH second step
  tmp[1] = _mm_xor_si128(tmp[1], tmp[4]);  // HIGH final step

  if (accumulate) {
    tmp[0] = _mm_xor_si128(tmp[0], _mm_loadu_si128((__m128i*)res));
    tmp[1] = _mm_xor_si128(tmp[1], _mm_loadu_si128((__m128i*)&res->v64[2]));
  }
  _mm_storeu_si128((__m128i*)res, tmp[0]);
  _mm_storeu_si128((__m128i*)&res->v64[2], tmp[1]);
}

EXPORT void new_modeling_indexed_dot256(void* out,const void* coefficients,
    const uint16_t* offsets,const void* products,uint64_t size) {
  new_modeling_indexed_dot256_core((gf256*)out,(const uint8_t*)coefficients,offsets,
      (const gf256*)products,size,0);
}
