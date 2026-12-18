#include <immintrin.h>
#include "vole_private.h"
#include "new_modeling_kernels.h"

// Two adjacent original binary layers. All group offsets are public;
// groups are disjoint and preserve the original operations within each group.
EXPORT void new_modeling_zeta_pair32_avx2(void* fields,const uint16_t* full,uint64_t nfull,
    const uint16_t* triangle,uint64_t ntriangle) {
  uint8_t* p=(uint8_t*)fields;
  for(uint64_t i=0;i<nfull;++i) {
    const uint16_t* g=full+4*i;
    const __m256i a=_mm256_loadu_si256((const __m256i*)(p+g[0]));
    __m256i b=_mm256_loadu_si256((const __m256i*)(p+g[1]));
    __m256i c=_mm256_loadu_si256((const __m256i*)(p+g[2]));
    __m256i d=_mm256_loadu_si256((const __m256i*)(p+g[3]));
    b=_mm256_xor_si256(b,a);d=_mm256_xor_si256(d,c);
    c=_mm256_xor_si256(c,a);d=_mm256_xor_si256(d,b);
    _mm256_storeu_si256((__m256i*)(p+g[1]),b);
    _mm256_storeu_si256((__m256i*)(p+g[2]),c);
    _mm256_storeu_si256((__m256i*)(p+g[3]),d);
  }
  for(uint64_t i=0;i<ntriangle;++i) {
    const uint16_t* g=triangle+3*i;
    const __m256i a=_mm256_loadu_si256((const __m256i*)(p+g[0]));
    const __m256i b=_mm256_loadu_si256((const __m256i*)(p+g[1]));
    const __m256i c=_mm256_loadu_si256((const __m256i*)(p+g[2]));
    _mm256_storeu_si256((__m256i*)(p+g[1]),_mm256_xor_si256(b,a));
    _mm256_storeu_si256((__m256i*)(p+g[2]),_mm256_xor_si256(c,a));
  }
}
EXPORT void new_modeling_taylor_pair32_avx2(void* fields,const uint16_t* full,uint64_t nfull,
    const uint16_t* triangle,uint64_t ntriangle,uint64_t mask0,uint64_t mask1) {
  uint8_t* p=(uint8_t*)fields;
  const __m256i m0=_mm256_set1_epi64x((long long)mask0);
  const __m256i m1=_mm256_set1_epi64x((long long)mask1);
  for(uint64_t i=0;i<nfull;++i) {
    const uint16_t* g=full+4*i;
    __m256i a=_mm256_loadu_si256((const __m256i*)(p+g[0]));
    __m256i b=_mm256_loadu_si256((const __m256i*)(p+g[1]));
    __m256i c=_mm256_loadu_si256((const __m256i*)(p+g[2]));
    const __m256i d=_mm256_loadu_si256((const __m256i*)(p+g[3]));
    a=_mm256_xor_si256(a,_mm256_and_si256(b,m0));
    c=_mm256_xor_si256(c,_mm256_and_si256(d,m0));
    a=_mm256_xor_si256(a,_mm256_and_si256(c,m1));
    b=_mm256_xor_si256(b,_mm256_and_si256(d,m1));
    _mm256_storeu_si256((__m256i*)(p+g[0]),a);
    _mm256_storeu_si256((__m256i*)(p+g[1]),b);
    _mm256_storeu_si256((__m256i*)(p+g[2]),c);
  }
  for(uint64_t i=0;i<ntriangle;++i) {
    const uint16_t* g=triangle+3*i;
    __m256i a=_mm256_loadu_si256((const __m256i*)(p+g[0]));
    const __m256i b=_mm256_loadu_si256((const __m256i*)(p+g[1]));
    const __m256i c=_mm256_loadu_si256((const __m256i*)(p+g[2]));
    a=_mm256_xor_si256(a,_mm256_and_si256(b,m0));
    a=_mm256_xor_si256(a,_mm256_and_si256(c,m1));
    _mm256_storeu_si256((__m256i*)(p+g[0]),a);
  }
}

// Process an unpaired zeta layer using 32-byte entries.
EXPORT void new_modeling_zeta_edges32_avx2(void* fields,const uint16_t* destinations,
    const uint16_t* sources,uint64_t count) {
  uint8_t* p=(uint8_t*)fields;
  for(uint64_t i=0;i<count;++i) {
    uint8_t* d=p+destinations[i];const uint8_t* s=p+sources[i];
    _mm256_storeu_si256((__m256i*)d,_mm256_xor_si256(
        _mm256_loadu_si256((const __m256i*)d),_mm256_loadu_si256((const __m256i*)s)));
  }
}

// Original four binary layers specialized only by public sparse degree.
EXPORT void new_modeling_zeta_sparse4_32_avx2(void* restrict fields,const uint16_t* restrict quadratic,uint64_t nquadratic,
    const uint16_t* restrict linear,uint64_t nlinear) {
  uint8_t* p=(uint8_t*)fields;
  for(uint64_t i=0;i<nquadratic;++i) {
    const uint16_t* g=quadratic+11*i;
    __m256i x0=_mm256_loadu_si256((const __m256i*)(p+g[0]));
    __m256i x1=_mm256_loadu_si256((const __m256i*)(p+g[1]));
    __m256i x2=_mm256_loadu_si256((const __m256i*)(p+g[2]));
    __m256i x3=_mm256_loadu_si256((const __m256i*)(p+g[3]));
    __m256i x4=_mm256_loadu_si256((const __m256i*)(p+g[4]));
    __m256i x5=_mm256_loadu_si256((const __m256i*)(p+g[5]));
    __m256i x6=_mm256_loadu_si256((const __m256i*)(p+g[6]));
    __m256i x8=_mm256_loadu_si256((const __m256i*)(p+g[7]));
    __m256i x9=_mm256_loadu_si256((const __m256i*)(p+g[8]));
    __m256i x10=_mm256_loadu_si256((const __m256i*)(p+g[9]));
    __m256i x12=_mm256_loadu_si256((const __m256i*)(p+g[10]));
    x1=_mm256_xor_si256(x1,x0);
    x3=_mm256_xor_si256(x3,x2);
    x5=_mm256_xor_si256(x5,x4);
    x9=_mm256_xor_si256(x9,x8);
    x2=_mm256_xor_si256(x2,x0);
    x3=_mm256_xor_si256(x3,x1);
    x6=_mm256_xor_si256(x6,x4);
    x10=_mm256_xor_si256(x10,x8);
    x4=_mm256_xor_si256(x4,x0);
    x5=_mm256_xor_si256(x5,x1);
    x6=_mm256_xor_si256(x6,x2);
    x12=_mm256_xor_si256(x12,x8);
    x8=_mm256_xor_si256(x8,x0);
    x9=_mm256_xor_si256(x9,x1);
    x10=_mm256_xor_si256(x10,x2);
    x12=_mm256_xor_si256(x12,x4);
    _mm256_storeu_si256((__m256i*)(p+g[1]),x1);
    _mm256_storeu_si256((__m256i*)(p+g[2]),x2);
    _mm256_storeu_si256((__m256i*)(p+g[3]),x3);
    _mm256_storeu_si256((__m256i*)(p+g[4]),x4);
    _mm256_storeu_si256((__m256i*)(p+g[5]),x5);
    _mm256_storeu_si256((__m256i*)(p+g[6]),x6);
    _mm256_storeu_si256((__m256i*)(p+g[7]),x8);
    _mm256_storeu_si256((__m256i*)(p+g[8]),x9);
    _mm256_storeu_si256((__m256i*)(p+g[9]),x10);
    _mm256_storeu_si256((__m256i*)(p+g[10]),x12);
  }
  for(uint64_t i=0;i<nlinear;++i) {
    const uint16_t* g=linear+5*i;
    __m256i x0=_mm256_loadu_si256((const __m256i*)(p+g[0]));
    __m256i x1=_mm256_loadu_si256((const __m256i*)(p+g[1]));
    __m256i x2=_mm256_loadu_si256((const __m256i*)(p+g[2]));
    __m256i x4=_mm256_loadu_si256((const __m256i*)(p+g[3]));
    __m256i x8=_mm256_loadu_si256((const __m256i*)(p+g[4]));
    x1=_mm256_xor_si256(x1,x0);
    x2=_mm256_xor_si256(x2,x0);
    x4=_mm256_xor_si256(x4,x0);
    x8=_mm256_xor_si256(x8,x0);
    _mm256_storeu_si256((__m256i*)(p+g[1]),x1);
    _mm256_storeu_si256((__m256i*)(p+g[2]),x2);
    _mm256_storeu_si256((__m256i*)(p+g[3]),x4);
    _mm256_storeu_si256((__m256i*)(p+g[4]),x8);
  }
}

// Original four binary layers specialized only by public sparse degree.
EXPORT void new_modeling_taylor_sparse4_32_avx2(void* restrict fields,const uint16_t* restrict quadratic,uint64_t nquadratic,
    const uint16_t* restrict linear,uint64_t nlinear,const uint64_t* masks) {
  uint8_t* p=(uint8_t*)fields;
  const __m256i m0=_mm256_set1_epi64x((long long)masks[0]);
  const __m256i m1=_mm256_set1_epi64x((long long)masks[1]);
  const __m256i m2=_mm256_set1_epi64x((long long)masks[2]);
  const __m256i m3=_mm256_set1_epi64x((long long)masks[3]);
  for(uint64_t i=0;i<nquadratic;++i) {
    const uint16_t* g=quadratic+11*i;
    __m256i x0=_mm256_loadu_si256((const __m256i*)(p+g[0]));
    __m256i x1=_mm256_loadu_si256((const __m256i*)(p+g[1]));
    __m256i x2=_mm256_loadu_si256((const __m256i*)(p+g[2]));
    __m256i x3=_mm256_loadu_si256((const __m256i*)(p+g[3]));
    __m256i x4=_mm256_loadu_si256((const __m256i*)(p+g[4]));
    __m256i x5=_mm256_loadu_si256((const __m256i*)(p+g[5]));
    __m256i x6=_mm256_loadu_si256((const __m256i*)(p+g[6]));
    __m256i x8=_mm256_loadu_si256((const __m256i*)(p+g[7]));
    __m256i x9=_mm256_loadu_si256((const __m256i*)(p+g[8]));
    __m256i x10=_mm256_loadu_si256((const __m256i*)(p+g[9]));
    __m256i x12=_mm256_loadu_si256((const __m256i*)(p+g[10]));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x1,m0));
    x2=_mm256_xor_si256(x2,_mm256_and_si256(x3,m0));
    x4=_mm256_xor_si256(x4,_mm256_and_si256(x5,m0));
    x8=_mm256_xor_si256(x8,_mm256_and_si256(x9,m0));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x2,m1));
    x1=_mm256_xor_si256(x1,_mm256_and_si256(x3,m1));
    x4=_mm256_xor_si256(x4,_mm256_and_si256(x6,m1));
    x8=_mm256_xor_si256(x8,_mm256_and_si256(x10,m1));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x4,m2));
    x1=_mm256_xor_si256(x1,_mm256_and_si256(x5,m2));
    x2=_mm256_xor_si256(x2,_mm256_and_si256(x6,m2));
    x8=_mm256_xor_si256(x8,_mm256_and_si256(x12,m2));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x8,m3));
    x1=_mm256_xor_si256(x1,_mm256_and_si256(x9,m3));
    x2=_mm256_xor_si256(x2,_mm256_and_si256(x10,m3));
    x4=_mm256_xor_si256(x4,_mm256_and_si256(x12,m3));
    _mm256_storeu_si256((__m256i*)(p+g[0]),x0);
    _mm256_storeu_si256((__m256i*)(p+g[1]),x1);
    _mm256_storeu_si256((__m256i*)(p+g[2]),x2);
    _mm256_storeu_si256((__m256i*)(p+g[4]),x4);
    _mm256_storeu_si256((__m256i*)(p+g[7]),x8);
  }
  for(uint64_t i=0;i<nlinear;++i) {
    const uint16_t* g=linear+5*i;
    __m256i x0=_mm256_loadu_si256((const __m256i*)(p+g[0]));
    __m256i x1=_mm256_loadu_si256((const __m256i*)(p+g[1]));
    __m256i x2=_mm256_loadu_si256((const __m256i*)(p+g[2]));
    __m256i x4=_mm256_loadu_si256((const __m256i*)(p+g[3]));
    __m256i x8=_mm256_loadu_si256((const __m256i*)(p+g[4]));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x1,m0));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x2,m1));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x4,m2));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x8,m3));
    _mm256_storeu_si256((__m256i*)(p+g[0]),x0);
  }
}

// Exact original three-variable tail, specialized by public degree bounds.
EXPORT void new_modeling_zeta_tail3_32_avx2(void* restrict fields,const uint16_t* restrict full,uint64_t nfull,
    const uint16_t* restrict quadratic,uint64_t nquadratic,const uint16_t* restrict linear,uint64_t nlinear) {
  uint8_t* p=(uint8_t*)fields;
  for(uint64_t i=0;i<nfull;++i) {
    const uint16_t* g=full+8*i;
    __m256i x0=_mm256_loadu_si256((const __m256i*)(p+g[0]));
    __m256i x1=_mm256_loadu_si256((const __m256i*)(p+g[1]));
    __m256i x2=_mm256_loadu_si256((const __m256i*)(p+g[2]));
    __m256i x3=_mm256_loadu_si256((const __m256i*)(p+g[3]));
    __m256i x4=_mm256_loadu_si256((const __m256i*)(p+g[4]));
    __m256i x5=_mm256_loadu_si256((const __m256i*)(p+g[5]));
    __m256i x6=_mm256_loadu_si256((const __m256i*)(p+g[6]));
    __m256i x7=_mm256_loadu_si256((const __m256i*)(p+g[7]));
    x1=_mm256_xor_si256(x1,x0);
    x3=_mm256_xor_si256(x3,x2);
    x5=_mm256_xor_si256(x5,x4);
    x7=_mm256_xor_si256(x7,x6);
    x2=_mm256_xor_si256(x2,x0);
    x3=_mm256_xor_si256(x3,x1);
    x6=_mm256_xor_si256(x6,x4);
    x7=_mm256_xor_si256(x7,x5);
    x4=_mm256_xor_si256(x4,x0);
    x5=_mm256_xor_si256(x5,x1);
    x6=_mm256_xor_si256(x6,x2);
    x7=_mm256_xor_si256(x7,x3);
    _mm256_storeu_si256((__m256i*)(p+g[1]),x1);
    _mm256_storeu_si256((__m256i*)(p+g[2]),x2);
    _mm256_storeu_si256((__m256i*)(p+g[3]),x3);
    _mm256_storeu_si256((__m256i*)(p+g[4]),x4);
    _mm256_storeu_si256((__m256i*)(p+g[5]),x5);
    _mm256_storeu_si256((__m256i*)(p+g[6]),x6);
    _mm256_storeu_si256((__m256i*)(p+g[7]),x7);
  }
  for(uint64_t i=0;i<nquadratic;++i) {
    const uint16_t* g=quadratic+7*i;
    __m256i x0=_mm256_loadu_si256((const __m256i*)(p+g[0]));
    __m256i x1=_mm256_loadu_si256((const __m256i*)(p+g[1]));
    __m256i x2=_mm256_loadu_si256((const __m256i*)(p+g[2]));
    __m256i x3=_mm256_loadu_si256((const __m256i*)(p+g[3]));
    __m256i x4=_mm256_loadu_si256((const __m256i*)(p+g[4]));
    __m256i x5=_mm256_loadu_si256((const __m256i*)(p+g[5]));
    __m256i x6=_mm256_loadu_si256((const __m256i*)(p+g[6]));
    x1=_mm256_xor_si256(x1,x0);
    x3=_mm256_xor_si256(x3,x2);
    x5=_mm256_xor_si256(x5,x4);
    x2=_mm256_xor_si256(x2,x0);
    x3=_mm256_xor_si256(x3,x1);
    x6=_mm256_xor_si256(x6,x4);
    x4=_mm256_xor_si256(x4,x0);
    x5=_mm256_xor_si256(x5,x1);
    x6=_mm256_xor_si256(x6,x2);
    _mm256_storeu_si256((__m256i*)(p+g[1]),x1);
    _mm256_storeu_si256((__m256i*)(p+g[2]),x2);
    _mm256_storeu_si256((__m256i*)(p+g[3]),x3);
    _mm256_storeu_si256((__m256i*)(p+g[4]),x4);
    _mm256_storeu_si256((__m256i*)(p+g[5]),x5);
    _mm256_storeu_si256((__m256i*)(p+g[6]),x6);
  }
  for(uint64_t i=0;i<nlinear;++i) {
    const uint16_t* g=linear+4*i;
    __m256i x0=_mm256_loadu_si256((const __m256i*)(p+g[0]));
    __m256i x1=_mm256_loadu_si256((const __m256i*)(p+g[1]));
    __m256i x2=_mm256_loadu_si256((const __m256i*)(p+g[2]));
    __m256i x4=_mm256_loadu_si256((const __m256i*)(p+g[3]));
    x1=_mm256_xor_si256(x1,x0);
    x2=_mm256_xor_si256(x2,x0);
    x4=_mm256_xor_si256(x4,x0);
    _mm256_storeu_si256((__m256i*)(p+g[1]),x1);
    _mm256_storeu_si256((__m256i*)(p+g[2]),x2);
    _mm256_storeu_si256((__m256i*)(p+g[3]),x4);
  }
}

// Exact original three-variable tail, specialized by public degree bounds.
EXPORT void new_modeling_taylor_tail3_32_avx2(void* restrict fields,const uint16_t* restrict full,uint64_t nfull,
    const uint16_t* restrict quadratic,uint64_t nquadratic,const uint16_t* restrict linear,uint64_t nlinear,const uint64_t* masks) {
  uint8_t* p=(uint8_t*)fields;
  const __m256i m0=_mm256_set1_epi64x((long long)masks[0]);
  const __m256i m1=_mm256_set1_epi64x((long long)masks[1]);
  const __m256i m2=_mm256_set1_epi64x((long long)masks[2]);
  for(uint64_t i=0;i<nfull;++i) {
    const uint16_t* g=full+8*i;
    __m256i x0=_mm256_loadu_si256((const __m256i*)(p+g[0]));
    __m256i x1=_mm256_loadu_si256((const __m256i*)(p+g[1]));
    __m256i x2=_mm256_loadu_si256((const __m256i*)(p+g[2]));
    __m256i x3=_mm256_loadu_si256((const __m256i*)(p+g[3]));
    __m256i x4=_mm256_loadu_si256((const __m256i*)(p+g[4]));
    __m256i x5=_mm256_loadu_si256((const __m256i*)(p+g[5]));
    __m256i x6=_mm256_loadu_si256((const __m256i*)(p+g[6]));
    __m256i x7=_mm256_loadu_si256((const __m256i*)(p+g[7]));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x1,m0));
    x2=_mm256_xor_si256(x2,_mm256_and_si256(x3,m0));
    x4=_mm256_xor_si256(x4,_mm256_and_si256(x5,m0));
    x6=_mm256_xor_si256(x6,_mm256_and_si256(x7,m0));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x2,m1));
    x1=_mm256_xor_si256(x1,_mm256_and_si256(x3,m1));
    x4=_mm256_xor_si256(x4,_mm256_and_si256(x6,m1));
    x5=_mm256_xor_si256(x5,_mm256_and_si256(x7,m1));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x4,m2));
    x1=_mm256_xor_si256(x1,_mm256_and_si256(x5,m2));
    x2=_mm256_xor_si256(x2,_mm256_and_si256(x6,m2));
    x3=_mm256_xor_si256(x3,_mm256_and_si256(x7,m2));
    _mm256_storeu_si256((__m256i*)(p+g[0]),x0);
    _mm256_storeu_si256((__m256i*)(p+g[1]),x1);
    _mm256_storeu_si256((__m256i*)(p+g[2]),x2);
    _mm256_storeu_si256((__m256i*)(p+g[3]),x3);
    _mm256_storeu_si256((__m256i*)(p+g[4]),x4);
    _mm256_storeu_si256((__m256i*)(p+g[5]),x5);
    _mm256_storeu_si256((__m256i*)(p+g[6]),x6);
  }
  for(uint64_t i=0;i<nquadratic;++i) {
    const uint16_t* g=quadratic+7*i;
    __m256i x0=_mm256_loadu_si256((const __m256i*)(p+g[0]));
    __m256i x1=_mm256_loadu_si256((const __m256i*)(p+g[1]));
    __m256i x2=_mm256_loadu_si256((const __m256i*)(p+g[2]));
    __m256i x3=_mm256_loadu_si256((const __m256i*)(p+g[3]));
    __m256i x4=_mm256_loadu_si256((const __m256i*)(p+g[4]));
    __m256i x5=_mm256_loadu_si256((const __m256i*)(p+g[5]));
    __m256i x6=_mm256_loadu_si256((const __m256i*)(p+g[6]));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x1,m0));
    x2=_mm256_xor_si256(x2,_mm256_and_si256(x3,m0));
    x4=_mm256_xor_si256(x4,_mm256_and_si256(x5,m0));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x2,m1));
    x1=_mm256_xor_si256(x1,_mm256_and_si256(x3,m1));
    x4=_mm256_xor_si256(x4,_mm256_and_si256(x6,m1));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x4,m2));
    x1=_mm256_xor_si256(x1,_mm256_and_si256(x5,m2));
    x2=_mm256_xor_si256(x2,_mm256_and_si256(x6,m2));
    _mm256_storeu_si256((__m256i*)(p+g[0]),x0);
    _mm256_storeu_si256((__m256i*)(p+g[1]),x1);
    _mm256_storeu_si256((__m256i*)(p+g[2]),x2);
    _mm256_storeu_si256((__m256i*)(p+g[4]),x4);
  }
  for(uint64_t i=0;i<nlinear;++i) {
    const uint16_t* g=linear+4*i;
    __m256i x0=_mm256_loadu_si256((const __m256i*)(p+g[0]));
    __m256i x1=_mm256_loadu_si256((const __m256i*)(p+g[1]));
    __m256i x2=_mm256_loadu_si256((const __m256i*)(p+g[2]));
    __m256i x4=_mm256_loadu_si256((const __m256i*)(p+g[3]));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x1,m0));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x2,m1));
    x0=_mm256_xor_si256(x0,_mm256_and_si256(x4,m2));
    _mm256_storeu_si256((__m256i*)(p+g[0]),x0);
  }
}
