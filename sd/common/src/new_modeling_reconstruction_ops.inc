#include "new_modeling_kernels.h"
EXPORT void new_modeling_xor_masked_offsets_avx2(bitvec_t* fields,uint64_t stride,
    const uint16_t* destinations,const uint16_t* sources,uint64_t count,uint64_t mask) {
  uint8_t* p=(uint8_t*)fields;
  if(stride==32) {
    const __m256i m=_mm256_set1_epi64x((long long)mask);
    for(uint64_t i=0;i<count;++i) {
      uint8_t* d=p+destinations[i];const uint8_t* s=p+sources[i];
      const __m256i a=_mm256_loadu_si256((const __m256i*)d);
      const __m256i b=_mm256_loadu_si256((const __m256i*)s);
      _mm256_storeu_si256((__m256i*)d,_mm256_xor_si256(a,_mm256_and_si256(b,m)));
    }
  } else {
    const __m128i m=_mm_set1_epi64x((long long)mask);
    for(uint64_t i=0;i<count;++i) {
      uint8_t* d=p+destinations[i];const uint8_t* s=p+sources[i];
      const __m128i a=_mm_loadu_si128((const __m128i*)d);
      const __m128i b=_mm_loadu_si128((const __m128i*)s);
      _mm_storeu_si128((__m128i*)d,_mm_xor_si128(a,_mm_and_si128(b,m)));
      if(stride==24) {
        const __m128i c=_mm_loadl_epi64((const __m128i*)(d+16));
        const __m128i e=_mm_loadl_epi64((const __m128i*)(s+16));
        _mm_storel_epi64((__m128i*)(d+16),_mm_xor_si128(c,_mm_and_si128(e,m)));
      }
    }
  }
}

EXPORT void new_modeling_convert192_stride_avx2(void* output,uint64_t out_stride,
    const void* input,uint64_t in_stride,uint64_t count) {
  uint8_t* out=(uint8_t*)output;const uint8_t* in=(const uint8_t*)input;
  for(uint64_t i=0;i<count;++i) {
    const __m128i lo=_mm_loadu_si128((const __m128i*)(in+i*in_stride));
    const __m128i hi=_mm_loadl_epi64((const __m128i*)(in+i*in_stride+16));
    if(out_stride==32) {
      _mm256_storeu_si256((__m256i*)(out+i*out_stride),_mm256_set_m128i(hi,lo));
    } else {
      _mm_storeu_si128((__m128i*)(out+i*out_stride),lo);
      _mm_storel_epi64((__m128i*)(out+i*out_stride+16),hi);
    }
  }
}

EXPORT void new_modeling_xor_offsets_fields_avx2(void* fields,uint64_t stride,
    const uint16_t* destinations,const uint16_t* sources,uint64_t count) {
  uint8_t* p=(uint8_t*)fields;
  for(uint64_t i=0;i<count;++i) {
    uint8_t* d=p+destinations[i];const uint8_t* s=p+sources[i];
    const __m256i a=_mm256_loadu_si256((const __m256i*)d);
    const __m256i b=_mm256_loadu_si256((const __m256i*)s);
    _mm256_storeu_si256((__m256i*)d,_mm256_xor_si256(a,b));
    if(stride==64) {
      const __m256i c=_mm256_loadu_si256((const __m256i*)(d+32));
      const __m256i e=_mm256_loadu_si256((const __m256i*)(s+32));
      _mm256_storeu_si256((__m256i*)(d+32),_mm256_xor_si256(c,e));
    } else {
      const __m128i c=_mm_loadu_si128((const __m128i*)(d+32));
      const __m128i e=_mm_loadu_si128((const __m128i*)(s+32));
      _mm_storeu_si128((__m128i*)(d+32),_mm_xor_si128(c,e));
    }
  }
}

static __always_inline void m4rm6_indexed_native(void* output,const void* input,
    const uint8_t* patterns,uint64_t ninputs,uint64_t noutputs,uint64_t stride) {
  uint8_t table[64*64] __attribute__((aligned(32)));
  uint8_t* out=(uint8_t*)output;const uint8_t* values=(const uint8_t*)input;
  memset(out,0,noutputs*stride);
  for(uint64_t first=0,group=0;first<ninputs;first+=6,++group) {
    {
      uint8_t* t=table;memset(t,0,stride);
      const uint64_t start=first,bits=ninputs-start<6?ninputs-start:6;
      for(uint64_t bit=0;bit<bits;++bit) {
        const uint64_t half=UINT64_C(1)<<bit;
        const __m256i x=_mm256_loadu_si256((const __m256i*)(values+(start+bit)*stride));
        __m256i y=_mm256_setzero_si256();
        if(stride==64)y=_mm256_loadu_si256((const __m256i*)(values+(start+bit)*stride+32));
        for(uint64_t j=0;j<half;++j) {
          const __m256i a=_mm256_loadu_si256((const __m256i*)(t+j*stride));
          _mm256_storeu_si256((__m256i*)(t+(j+half)*stride),_mm256_xor_si256(a,x));
          if(stride==64) {
            const __m256i b=_mm256_loadu_si256((const __m256i*)(t+j*stride+32));
            _mm256_storeu_si256((__m256i*)(t+(j+half)*stride+32),_mm256_xor_si256(b,y));
          }
        }
      }
    }
    for(uint64_t chunk=0;chunk<noutputs;chunk+=128) {
      const uint64_t end=noutputs-chunk<128?noutputs:chunk+128;
      for(uint64_t j=chunk;j<end;++j) {
        const uint64_t i0=patterns[group*noutputs+j]*stride;
        for(uint64_t lane=0;lane<stride;lane+=32) {
          __m256i value=_mm256_loadu_si256((const __m256i*)(table+i0+lane));
          value=_mm256_xor_si256(value,_mm256_loadu_si256((const __m256i*)(out+j*stride+lane)));
          _mm256_storeu_si256((__m256i*)(out+j*stride+lane),value);
        }
      }
    }
  }
}
EXPORT void new_modeling_m4rm6_indexed_avx2(void* out,const void* values,
    const uint8_t* patterns,uint64_t ninputs,uint64_t noutputs,uint64_t stride) {
  if(stride==64)m4rm6_indexed_native(out,values,patterns,ninputs,noutputs,64);
  else m4rm6_indexed_native(out,values,patterns,ninputs,noutputs,32);
}

EXPORT void new_modeling_xor_label_groups_avx2(void* fields,uint64_t stride,const void* labels,
    const uint16_t* ranks,const uint16_t* offsets,uint64_t nlabels) {
  uint8_t* p=(uint8_t*)fields;const uint8_t* values=(const uint8_t*)labels;
  for(uint64_t label=1;label<nlabels;++label) {
    if(stride==64) {
      const __m256i x=_mm256_loadu_si256((const __m256i*)(values+label*stride));
      const __m256i y=_mm256_loadu_si256((const __m256i*)(values+label*stride+32));
      for(uint64_t j=offsets[label];j<offsets[label+1];++j) {
        uint8_t* out=p+ranks[j]*stride;
        _mm256_storeu_si256((__m256i*)out,_mm256_xor_si256(_mm256_loadu_si256((const __m256i*)out),x));
        _mm256_storeu_si256((__m256i*)(out+32),_mm256_xor_si256(_mm256_loadu_si256((const __m256i*)(out+32)),y));
      }
    } else if(stride==32) {
      const __m256i x=_mm256_loadu_si256((const __m256i*)(values+label*stride));
      for(uint64_t j=offsets[label];j<offsets[label+1];++j) {
        uint8_t* out=p+ranks[j]*stride;
        _mm256_storeu_si256((__m256i*)out,_mm256_xor_si256(_mm256_loadu_si256((const __m256i*)out),x));
      }
    } else {
      const __m128i x=_mm_loadu_si128((const __m128i*)(values+label*stride));
      __m128i y=_mm_setzero_si128();
      if(stride==24)y=_mm_loadl_epi64((const __m128i*)(values+label*stride+16));
      for(uint64_t j=offsets[label];j<offsets[label+1];++j) {
        uint8_t* out=p+ranks[j]*stride;
        _mm_storeu_si128((__m128i*)out,_mm_xor_si128(_mm_loadu_si128((const __m128i*)out),x));
        if(stride==24)_mm_storel_epi64((__m128i*)(out+16),
            _mm_xor_si128(_mm_loadl_epi64((const __m128i*)(out+16)),y));
      }
    }
  }
}

EXPORT void new_modeling_subset_sums_avx2(void* output,const void* variables,uint64_t width,uint64_t stride) {
  uint8_t* out=(uint8_t*)output;const uint8_t* v=(const uint8_t*)variables;
  memset(out,0,stride);
  for(uint64_t bit=0;bit<width;++bit) {
    const uint64_t half=UINT64_C(1)<<bit;
    if(stride==32) {
      const __m256i x=_mm256_loadu_si256((const __m256i*)(v+bit*stride));
      for(uint64_t j=0;j<half;++j)
        _mm256_storeu_si256((__m256i*)(out+(j+half)*stride),
            _mm256_xor_si256(_mm256_loadu_si256((const __m256i*)(out+j*stride)),x));
    } else {
      const __m128i x=_mm_loadu_si128((const __m128i*)(v+bit*stride));
      __m128i y=_mm_setzero_si128();
      if(stride==24)y=_mm_loadl_epi64((const __m128i*)(v+bit*stride+16));
      for(uint64_t j=0;j<half;++j) {
        _mm_storeu_si128((__m128i*)(out+(j+half)*stride),
            _mm_xor_si128(_mm_loadu_si128((const __m128i*)(out+j*stride)),x));
        if(stride==24)_mm_storel_epi64((__m128i*)(out+(j+half)*stride+16),
            _mm_xor_si128(_mm_loadl_epi64((const __m128i*)(out+j*stride+16)),y));
      }
    }
  }
}

static __always_inline __m256i load_native192_padded(const uint8_t* p) {
  return _mm256_set_m128i(_mm_loadl_epi64((const __m128i*)(p+16)),
      _mm_loadu_si128((const __m128i*)p));
}
EXPORT void new_modeling_finish_primary192_avx2(void* fields,const uint16_t* uncovered,
    uint64_t nuncovered,const uint16_t* source_bytes,const uint16_t* boundaries,
    const uint16_t* destination_bytes,uint64_t nsources) {
  uint8_t* out=(uint8_t*)fields;
  const __m256i zero=_mm256_setzero_si256();
  for(uint64_t i=0;i<nuncovered;++i)
    _mm256_storeu_si256((__m256i*)(out+32*uncovered[i]),zero);
  // SD L3 source entries are outside VX; all targets are nonzero VX. Thus a
  // secondary update never overwrites any original field read by this loop.
  for(uint64_t i=0;i<nsources;++i) {
    const __m256i value=_mm256_loadu_si256((const __m256i*)(out+source_bytes[i]));
    for(uint64_t j=boundaries[i];j<boundaries[i+1];++j) {
      uint8_t* d=out+destination_bytes[j];
      _mm256_storeu_si256((__m256i*)d,
          _mm256_xor_si256(_mm256_loadu_si256((const __m256i*)d),value));
    }
  }
}
EXPORT __attribute__((noinline)) void new_modeling_reconstruct_wide192_avx2(void* output,const void* input,uint64_t points,
    const uint16_t* primary,const uint16_t* secondary_offsets,const uint16_t* secondary,
    const uint16_t* secondary_points,uint64_t secondary_point_count,
    const uint16_t* uncovered,uint64_t uncovered_count,const uint16_t* destinations,
    const uint16_t* sources,uint64_t edges,const void* labels,
    const uint16_t* seed_ranks,const uint16_t* seed_offsets,uint64_t nlabels) {
  CASSERT(points==550,"model L3 requires550 points");
  (void)points;
  uint8_t* out=(uint8_t*)output;const uint8_t* h=(const uint8_t*)input;
  const __m256i zero=_mm256_setzero_si256();
  for(uint64_t j=0;j<uncovered_count;++j)_mm256_storeu_si256((__m256i*)(out+uncovered[j]*32),zero);
  for(uint64_t j=0;j<550;++j)
    _mm256_storeu_si256((__m256i*)(out+primary[j]*32),load_native192_padded(h+j*24));
  for(uint64_t i=0;i<secondary_point_count;++i) {
    const uint64_t point=secondary_points[i];
    const uint64_t begin=secondary_offsets[point],end=secondary_offsets[point+1];
    const __m256i value=load_native192_padded(h+point*24);
    for(uint64_t j=begin;j<end;++j) {
      uint8_t* d=out+secondary[j]*32;
      _mm256_storeu_si256((__m256i*)d,_mm256_xor_si256(_mm256_loadu_si256((const __m256i*)d),value));
    }
  }
  new_modeling_xor_label_groups_avx2(out,32,labels,seed_ranks,seed_offsets,nlabels);
  for(uint64_t j=0;j<edges;++j) {
    uint8_t* d=out+destinations[j];const uint8_t* s=out+sources[j];
    _mm256_storeu_si256((__m256i*)d,_mm256_xor_si256(
        _mm256_loadu_si256((const __m256i*)d),_mm256_loadu_si256((const __m256i*)s)));
  }
}
