// Members of model<Profile>. Monomials are reused within this call.
// Every reconstruction/member polynomial is materialized before weighting.
// Public H coefficients are never fused with reconstruction coefficients.
static constexpr size_t direct_polynomials=P::mu+E::membership_count;
inline static constexpr auto direct_coefficients=[] {
  std::array<std::array<uint8_t,E::monomial_count>,direct_polynomials> out{};
  for(size_t q=0;q<P::mu;++q) {
    if constexpr(Eta==12) {
      for(size_t rank=0;rank<E::monomial_count;++rank)
        out[q][rank]=E::get_bit(E::reconstruction_rows[rank],q);
    } else {
      std::array<new_modeling::constraints::public_bit,P::mu> values{};
      std::array<new_modeling::constraints::public_bit,E::monomial_count> coefficients{};
      values[q].v=1;
      E::template reconstruct_compact_fixed<P::mu>(values.data(),coefficients.data());
      for(size_t rank=0;rank<E::monomial_count;++rank)out[q][rank]=coefficients[rank].v;
    }
  }
  for(size_t j=0;j<E::membership_count;++j)
    for(size_t rank=0;rank<E::monomial_count;++rank)
      out[P::mu+j][rank]=(E::membership_coefficients()[rank]>>j)&1u;
  return out;
}();

inline static constexpr auto direct_degrees=[] {
  std::array<uint8_t,direct_polynomials> out{};
  for(size_t q=0;q<direct_polynomials;++q)
    for(size_t r=0;r<E::monomial_count;++r)if(direct_coefficients[q][r])
      out[q]=std::max<uint8_t>(out[q],std::popcount(E::monomials[r]));
  return out;
}();
inline static constexpr auto direct_order=[] {
  std::array<uint16_t,direct_polynomials> out{};size_t count=0;
  for(size_t d=0;d<=E::degree;++d)for(size_t q=0;q<direct_polynomials;++q)
    if(direct_degrees[q]==d)out[count++]=uint16_t(q);
  return out;
}();
inline static constexpr auto direct_weight_offsets=[] {
  std::array<uint16_t,E::degree+1> out{};
  for(size_t d=1;d<=E::degree;++d) {
    size_t first=0;while(first<direct_polynomials&&direct_degrees[direct_order[first]]<d)++first;
    out[d]=uint16_t(first);
  }
  return out;
}();
struct direct_monomial_plan {
  std::array<uint16_t,E::monomial_count> parent{};
  std::array<uint8_t,E::monomial_count> variable{},degree{},needed{};
  bool valid=true;
};
inline static constexpr auto direct_monomials=[] {
  direct_monomial_plan out{};
  for(size_t r=1;r<E::monomial_count;++r) {
    const uint16_t mask=E::monomials[r];const size_t bit=std::countr_zero(mask);
    out.parent[r]=E::monomial_ranks[mask^(size_t{1}<<bit)];
    out.variable[r]=uint8_t(bit);out.degree[r]=uint8_t(std::popcount(mask));
    out.valid&=out.parent[r]<r;
  }
  for(size_t q=0;q<direct_polynomials;++q)for(size_t r=0;r<E::monomial_count;++r)
    out.needed[r]|=direct_coefficients[q][r];
  for(size_t r=E::monomial_count;r-- >1;)if(out.needed[r])
    for(size_t bit=0;bit<Eta;++bit)if(E::monomials[r]&(size_t{1}<<bit))
      out.needed[E::monomial_ranks[E::monomials[r]^(size_t{1}<<bit)]]=1;
  return out;
}();
static_assert(direct_monomials.valid&&sizeof(F)==bytes);
static constexpr size_t direct_slot=bytes==16?16:32;
struct direct_taylor_schedule {
  std::array<std::array<uint32_t,Eta+1>,E::degree> offsets{};
  std::array<uint16_t,(E::degree-1)*E::zeta_edge_count> destinations{},sources{};
};
inline static constexpr auto direct_taylor=[] {
  direct_taylor_schedule out{};size_t at=0;
  for(size_t degree=1;degree<E::degree;++degree) {
    for(size_t bit=0;bit<Eta;++bit) {
      out.offsets[degree][bit]=uint32_t(at);
      for(size_t i=E::zeta_schedule.offsets[bit];i<E::zeta_schedule.offsets[bit+1];++i) {
        const size_t source=E::zeta_schedule.sources[i],dest=E::zeta_schedule.destinations[i];
        if(direct_monomials.needed[dest]&&direct_monomials.degree[source]>=degree) {
          out.sources[at]=uint16_t(source*direct_slot);
          out.destinations[at++]=uint16_t(dest*direct_slot);
        }
      }
    }
    out.offsets[degree][Eta]=uint32_t(at);
  }
  return out;
}();
static_assert(E::monomial_count*direct_slot<=65536);

static constexpr size_t direct_groups=(E::monomial_count+5)/6;
inline static constexpr auto direct_patterns=[] {
  std::array<uint8_t,direct_groups*direct_polynomials> out{};
  for(size_t group=0;group<direct_groups;++group)for(size_t pos=0;pos<direct_polynomials;++pos) {
    const auto q=direct_order[pos];uint8_t pattern=0;
    for(size_t bit=0;bit<6&&6*group+bit<E::monomial_count;++bit)
      pattern|=uint8_t(direct_coefficients[q][6*group+bit]<<bit);
    out[group*direct_polynomials+pos]=pattern;
  }
  return out;
}();
inline static constexpr size_t direct_map_count=[] {
  size_t out=0;for(auto v:direct_patterns)out+=v!=0;return out;
}();
struct direct_map_schedule {
  std::array<uint32_t,direct_groups+1> offsets{};
  std::array<uint16_t,direct_map_count> destinations{};
  std::array<uint8_t,direct_map_count> patterns{};
};
inline static constexpr auto direct_map=[] {
  direct_map_schedule out{};size_t at=0;
  for(size_t group=0;group<direct_groups;++group) {
    out.offsets[group]=uint32_t(at);
    for(size_t q=0;q<direct_polynomials;++q)if(direct_patterns[group*direct_polynomials+q]) {
      out.destinations[at]=uint16_t(q);out.patterns[at++]=direct_patterns[group*direct_polynomials+q];
    }
  }
  out.offsets[direct_groups]=uint32_t(at);return out;
}();

// The degree-four reconstruction already factors as Z*S. Evaluate its
// transpose S^T*Z^T on monomial values, preserving the sparse model circuit.
inline static constexpr size_t direct_sparse_count=[] {
  size_t count=0;
  if constexpr(Eta!=12) {
    const auto& seed=E::membership_seeds();
    for(size_t q=0;q<P::mu;++q)count+=E::scatter_schedule.offsets[q+1]-E::scatter_schedule.offsets[q];
    for(size_t bit=0;bit<E::membership_count;++bit)
      for(size_t label=1;label<(size_t{1}<<E::membership_count);++label)
        if(label&(size_t{1}<<bit))count+=seed.offsets[label+1]-seed.offsets[label];
  }
  return count;
}();
struct direct_sparse_schedule {
  std::array<uint32_t,direct_polynomials+1> offsets{};
  std::array<uint16_t,direct_sparse_count> ranks{};
};
inline static constexpr auto direct_sparse=[] {
  direct_sparse_schedule out{};size_t at=0;
  if constexpr(Eta!=12) {
    const auto& seed=E::membership_seeds();
    for(size_t pos=0;pos<direct_polynomials;++pos) {
      out.offsets[pos]=uint32_t(at);const size_t q=direct_order[pos];
      if(q<P::mu) {
        for(size_t i=E::scatter_schedule.offsets[q];i<E::scatter_schedule.offsets[q+1];++i)
          out.ranks[at++]=E::scatter_schedule.destinations[i];
      } else {
        const size_t bit=q-P::mu;
        for(size_t label=1;label<(size_t{1}<<E::membership_count);++label)if(label&(size_t{1}<<bit))
          for(size_t i=seed.offsets[label];i<seed.offsets[label+1];++i)out.ranks[at++]=seed.ranks[i];
      }
    }
    out.offsets[direct_polynomials]=uint32_t(at);
  }
  return out;
}();
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
struct direct_vectors { __m256i low,high; };
__attribute__((target("avx2"),always_inline)) static inline __m256i direct_load_field(const uint8_t* p) {
  if constexpr(bytes==16)return _mm256_zextsi128_si256(_mm_loadu_si128(reinterpret_cast<const __m128i*>(p)));
  else return _mm256_loadu_si256(reinterpret_cast<const __m256i*>(p));
}
template<size_t Active>
__attribute__((target("avx2"),always_inline)) static inline direct_vectors direct_pack_fields(__m256i a,__m256i b) {
  direct_vectors out{a,_mm256_setzero_si256()};
  if constexpr(Active==2) {
    if constexpr(bytes==16)out.low=_mm256_set_m128i(_mm256_castsi256_si128(b),_mm256_castsi256_si128(a));
    else if constexpr(bytes==24) {
      const auto bl=_mm256_castsi256_si128(b),bh=_mm256_extracti128_si256(b,1);
      const auto ah=_mm256_extracti128_si256(a,1);
      out.low=_mm256_set_m128i(_mm_unpacklo_epi64(ah,bl),_mm256_castsi256_si128(a));
      out.high=_mm256_zextsi128_si256(_mm_alignr_epi8(bh,bl,8));
    } else out.high=b;
  }
  return out;
}
template<size_t Active>
__attribute__((target("avx2"),always_inline)) static inline direct_vectors direct_load_vectors(const uint8_t* p) {
  constexpr size_t stride=Active*bytes;
  direct_vectors out{_mm256_setzero_si256(),_mm256_setzero_si256()};
  if constexpr(stride>=32)out.low=_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p));
  else {
    out.low=_mm256_zextsi128_si256(_mm_loadu_si128(reinterpret_cast<const __m128i*>(p)));
    if constexpr(stride==24)out.low=_mm256_inserti128_si256(out.low,_mm_loadl_epi64(reinterpret_cast<const __m128i*>(p+16)),1);
  }
  if constexpr(stride==48)out.high=_mm256_zextsi128_si256(_mm_loadu_si128(reinterpret_cast<const __m128i*>(p+32)));
  else if constexpr(stride==64)out.high=_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p+32));
  return out;
}
template<size_t Active>
__attribute__((target("avx2"),always_inline)) static inline void direct_store_vectors(uint8_t* p,direct_vectors x) {
  constexpr size_t stride=Active*bytes;
  if constexpr(stride>=32)_mm256_storeu_si256(reinterpret_cast<__m256i*>(p),x.low);
  else {
    _mm_storeu_si128(reinterpret_cast<__m128i*>(p),_mm256_castsi256_si128(x.low));
    if constexpr(stride==24)_mm_storel_epi64(reinterpret_cast<__m128i*>(p+16),_mm256_extracti128_si256(x.low,1));
  }
  if constexpr(stride==48)_mm_storeu_si128(reinterpret_cast<__m128i*>(p+32),_mm256_castsi256_si128(x.high));
  else if constexpr(stride==64)_mm256_storeu_si256(reinterpret_cast<__m256i*>(p+32),x.high);
}
__attribute__((target("avx2"),always_inline)) static inline direct_vectors direct_xor_vectors(direct_vectors a,direct_vectors b) {
  return {_mm256_xor_si256(a.low,b.low),_mm256_xor_si256(a.high,b.high)};
}
template<size_t Width>
__attribute__((target("avx2"),always_inline)) static inline direct_vectors direct_load_padded(const uint8_t* p) {
  direct_vectors x{_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p)),_mm256_setzero_si256()};
  if constexpr(Width==64)x.high=_mm256_loadu_si256(reinterpret_cast<const __m256i*>(p+32));
  return x;
}
template<size_t Width>
__attribute__((target("avx2"),always_inline)) static inline void direct_store_padded(uint8_t* p,direct_vectors x) {
  _mm256_storeu_si256(reinterpret_cast<__m256i*>(p),x.low);
  if constexpr(Width==64)_mm256_storeu_si256(reinterpret_cast<__m256i*>(p+32),x.high);
}
template<size_t Active,size_t Count>
__attribute__((target("avx2"),always_inline)) static inline void direct_map_window_output(
    uint8_t* out,const uint8_t* tables,size_t first_group,size_t groups,size_t first_output) {
  constexpr size_t width=Active*direct_slot;
  direct_vectors acc[Count];
  #pragma GCC unroll 8
  for(size_t i=0;i<Count;++i)acc[i]=direct_load_padded<width>(out+(first_output+i)*width);
  for(size_t group=0;group<groups;++group) {
    const auto* patterns=direct_patterns.data()+(first_group+group)*direct_polynomials+first_output;
    const auto* table=tables+group*64*width;
    #pragma GCC unroll 8
    for(size_t i=0;i<Count;++i)
      acc[i]=direct_xor_vectors(acc[i],direct_load_padded<width>(table+size_t{patterns[i]}*width));
  }
  #pragma GCC unroll 8
  for(size_t i=0;i<Count;++i)direct_store_padded<width>(out+(first_output+i)*width,acc[i]);
}
// Two consumed L1 planes become coordinate output after the public transpose.
// mapped is the existing work buffer; a/b are adjacent and dead after this use.
__attribute__((target("avx2"))) static void direct_map_l1_pair(
    uint8_t* mapped,uint8_t* a,const uint8_t* b) {
  static_assert(Eta==10&&bytes==16&&direct_slot==16&&direct_polynomials==E::monomial_count);
  for(size_t rank=0;rank<E::monomial_count;++rank)
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(mapped+rank*32),
        _mm256_set_m128i(_mm_loadu_si128(reinterpret_cast<const __m128i*>(b+rank*16)),
                        _mm_loadu_si128(reinterpret_cast<const __m128i*>(a+rank*16))));
  new_modeling_direct_l1_transpose32_avx2(mapped);
  for(size_t pos=0;pos<direct_polynomials;++pos) {
    auto acc=_mm256_setzero_si256();
    for(size_t i=direct_sparse.offsets[pos];i<direct_sparse.offsets[pos+1];++i)
      acc=_mm256_xor_si256(acc,_mm256_loadu_si256(
          reinterpret_cast<const __m256i*>(mapped+direct_sparse.ranks[i]*32)));
    _mm256_storeu_si256(reinterpret_cast<__m256i*>(a+pos*32),acc);
  }
}
template<size_t Active>
__attribute__((target("avx2"))) static void direct_map_native(void* output,uint8_t* a,uint8_t* b) {
  constexpr size_t stride=Active*bytes;
  auto* out=static_cast<uint8_t*>(output);
  if constexpr(Eta!=12) {
    for(size_t bit=Eta;bit-- >0;)
      for(size_t i=E::zeta_schedule.offsets[bit];i<E::zeta_schedule.offsets[bit+1];++i) {
        const size_t lo=E::zeta_schedule.sources[i]*direct_slot,hi=E::zeta_schedule.destinations[i]*direct_slot;
        const auto x=_mm256_xor_si256(direct_load_field(a+lo),direct_load_field(a+hi));
        if constexpr(bytes==16)_mm_storeu_si128(reinterpret_cast<__m128i*>(a+lo),_mm256_castsi256_si128(x));
        else _mm256_storeu_si256(reinterpret_cast<__m256i*>(a+lo),x);
        if constexpr(Active==2) {
          const auto y=_mm256_xor_si256(direct_load_field(b+lo),direct_load_field(b+hi));
          if constexpr(bytes==16)_mm_storeu_si128(reinterpret_cast<__m128i*>(b+lo),_mm256_castsi256_si128(y));
          else _mm256_storeu_si256(reinterpret_cast<__m256i*>(b+lo),y);
        }
      }
    for(size_t pos=0;pos<direct_polynomials;++pos) {
      auto x=_mm256_setzero_si256(),y=_mm256_setzero_si256();
      for(size_t i=direct_sparse.offsets[pos];i<direct_sparse.offsets[pos+1];++i) {
        const size_t offset=direct_sparse.ranks[i]*direct_slot;
        x=_mm256_xor_si256(x,direct_load_field(a+offset));
        if constexpr(Active==2)y=_mm256_xor_si256(y,direct_load_field(b+offset));
      }
      direct_store_vectors<Active>(out+pos*stride,direct_pack_fields<Active>(x,y));
    }
  } else {
    // This scheme's fixed interpolation map is traversed four groups at a
    // time. Reuse each subset table and keep output coordinates in registers.
    constexpr size_t width=Active*direct_slot,window=4,tile=Active==1?8:4;
    alignas(32) ephemeral_array<uint8_t,window*64*width> tables;
    memset(out,0,direct_polynomials*width);
    for(size_t first_group=0;first_group<direct_groups;first_group+=window) {
      const size_t groups=std::min(window,direct_groups-first_group);
      for(size_t group=0;group<groups;++group) {
        auto* table=tables.data()+group*64*width;
        const size_t first=(first_group+group)*6,bits=std::min(size_t{6},E::monomial_count-first);
        memset(table,0,width);
        for(size_t bit=0;bit<bits;++bit) {
          const size_t offset=(first+bit)*direct_slot;
          direct_vectors values{direct_load_field(a+offset),_mm256_setzero_si256()};
          if constexpr(Active==2)values.high=direct_load_field(b+offset);
          const size_t half=size_t{1}<<bit;
          for(size_t j=0;j<half;++j)
            direct_store_padded<width>(table+(j+half)*width,
                direct_xor_vectors(direct_load_padded<width>(table+j*width),values));
        }
      }
      for(size_t q=0;q+tile<=direct_polynomials;q+=tile)
        direct_map_window_output<Active,tile>(out,tables.data(),first_group,groups,q);
      if constexpr(direct_polynomials%tile)
        direct_map_window_output<Active,direct_polynomials%tile>(out,tables.data(),first_group,groups,
            direct_polynomials-direct_polynomials%tile);
    }
  }
}
#endif
template<size_t Active> static void direct_reconstruct(const vole_parameters* vp,void* output,uint8_t* a,uint8_t* b) {
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
  if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {direct_map_native<Active>(output,a,b);return;}
#endif
  constexpr size_t stride=Active*bytes;auto* out=static_cast<uint8_t*>(output);
  if constexpr(Eta!=12) {
    for(size_t bit=Eta;bit-- >0;)
      for(size_t i=E::zeta_schedule.offsets[bit];i<E::zeta_schedule.offsets[bit+1];++i) {
        const size_t lo=E::zeta_schedule.sources[i]*direct_slot,hi=E::zeta_schedule.destinations[i]*direct_slot;
        vp->bitvec_xor_to(bytes,a+lo,a+hi);
        if constexpr(Active==2)vp->bitvec_xor_to(bytes,b+lo,b+hi);
      }
    for(size_t pos=0;pos<direct_polynomials;++pos) {
      memset(out+pos*stride,0,stride);
      for(size_t i=direct_sparse.offsets[pos];i<direct_sparse.offsets[pos+1];++i) {
        const size_t offset=direct_sparse.ranks[i]*direct_slot;
        vp->bitvec_xor_to(bytes,out+pos*stride,a+offset);
        if constexpr(Active==2)vp->bitvec_xor_to(bytes,out+pos*stride+bytes,b+offset);
      }
    }
  } else {
    constexpr size_t width=Active*direct_slot,output_stride=width;
    alignas(32) ephemeral_array<uint8_t,64*width> table;
    ephemeral_array<uint8_t,width> values;values.fill(0);
    memset(out,0,direct_polynomials*output_stride);
    for(size_t group=0;group<direct_groups;++group) {
      const size_t begin=direct_map.offsets[group],end=direct_map.offsets[group+1];
      if(begin==end)continue;
      const size_t first=group*6,bits=std::min(size_t{6},E::monomial_count-first);
      memset(table.data(),0,width);
      for(size_t bit=0;bit<bits;++bit) {
        memcpy(values.data(),a+(first+bit)*direct_slot,bytes);
        if constexpr(Active==2)memcpy(values.data()+direct_slot,b+(first+bit)*direct_slot,bytes);
        for(size_t j=0;j<(size_t{1}<<bit);++j)
          vp->bitvec_xor(width,table.data()+(j+(size_t{1}<<bit))*width,table.data()+j*width,values.data());
      }
      for(size_t i=begin;i<end;++i)
        vp->bitvec_xor_to(width,out+direct_map.destinations[i]*output_stride,table.data()+direct_map.patterns[i]*width);
    }
  }
}
template<bool Prover> static void direct_block(const vole_parameters* vp,void* out,
    const void* inputs,const void* h,const void* weights,size_t block=0,bool scattered=false) {
  F::backend=vp;constexpr size_t planes=Prover?E::degree+1:1;
  alignas(32) ephemeral_array<uint8_t,planes*E::monomial_count*direct_slot> monomials;
  monomials.fill(0);monomials[0]=1;
  ephemeral_array<F,Eta> tags;
  ephemeral_array<uint8_t,Eta> witness;
  ephemeral_array<uint64_t,Eta> masks;
  const auto* in=static_cast<const uint8_t*>(inputs);
  const auto value=[&](size_t plane,size_t rank) {
    return monomials.data()+(plane*E::monomial_count+rank)*direct_slot;
  };
  for(size_t bit=0;bit<Eta;++bit) {
    tags[bit]=F::load_dup(in+((Prover?2:1)*bit+(Prover?1:0))*bytes);
    if constexpr(Prover) {
      witness[bit]=in[2*bit*bytes]&1u;
      masks[bit]=vp->ct.mask_eq(witness[bit],1);
    }
  }
  // Generate each tag monomial once. Prover buckets initially contain only
  // the top-degree coefficient; the constant coefficient is a Boolean product.
  for(size_t rank=1;rank<E::monomial_count;++rank)if(direct_monomials.needed[rank]) {
    const size_t d=direct_monomials.degree[rank],bit=direct_monomials.variable[rank],parent=direct_monomials.parent[rank];
    if constexpr(Prover)value(0,rank)[0]=value(0,parent)[0]&witness[bit];
    const size_t plane=Prover?d:0;
    if(d==1)memcpy(value(plane,rank),tags[bit].raw(),bytes);
    else vp->flambda_product(value(plane,rank),value(Prover?d-1:0,parent),tags[bit].raw());
  }
  // Dual Taylor: bucket_j[A] ^= w_i * bucket_j[A-{i}]. This acts solely
  // on monomial values. H and membership weights enter after reconstruction.
  if constexpr(Prover)for(size_t degree=1;degree<E::degree;++degree) {
    auto* plane=value(degree,0);
    for(size_t bit=0;bit<Eta;++bit) {
      const size_t first=direct_taylor.offsets[degree][bit],end=direct_taylor.offsets[degree][bit+1];
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
      if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
        new_modeling_xor_masked_offsets_avx2(plane,direct_slot,direct_taylor.destinations.data()+first,
            direct_taylor.sources.data()+first,end-first,masks[bit]);
        continue;
      }
#endif
      for(size_t i=first;i<end;++i)
        vp->ct.bitvec_xor_to_masked(plane+direct_taylor.destinations[i],direct_slot,
            plane+direct_taylor.sources[i],masks[bit]);
    }
  }
  alignas(32) ephemeral_array<uint8_t,(Eta==12?2*direct_slot:2*bytes)*direct_polynomials> mapped;
  ephemeral_array<F,direct_polynomials> scales;
  const auto* matrix=static_cast<const uint8_t*>(h);const auto* gamma=static_cast<const uint8_t*>(weights);
  for(size_t pos=0;pos<direct_polynomials;++pos) {
    const size_t q=direct_order[pos];const uint8_t* weight;
    if(q<P::mu) {
      size_t offset=(block*P::mu+q)*bytes;
      if constexpr(Eta==11)if(scattered)offset=fold_destinations32[block*P::mu+q];
      weight=matrix+offset;
    } else weight=gamma+(q-P::mu)*bytes;
    scales[pos]=F::load_dup(weight);
  }
  auto* output=static_cast<uint8_t*>(out);
  memset(output,0,planes*bytes);
  const auto weight=[&]<size_t Active>(size_t degree) {
    constexpr size_t coordinate_stride=Eta==12?Active*direct_slot:Active*bytes;
    constexpr size_t lane_stride=Eta==12?direct_slot:bytes;
    const uint8_t* coordinates=mapped.data();
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(Eta==10&&Active==2) {
      if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
        direct_map_l1_pair(mapped.data(),value(degree,0),value(degree+1,0));
        coordinates=value(degree,0);
      } else direct_reconstruct<Active>(vp,mapped.data(),value(degree,0),value(degree+1,0));
    } else
#endif
      direct_reconstruct<Active>(vp,mapped.data(),value(degree,0),Active==2?value(degree+1,0):nullptr);
    for(size_t lane=0;lane<Active;++lane) {
      const size_t j=degree+lane,first=Prover?direct_weight_offsets[j]:direct_weight_offsets[1];
      if constexpr(Prover) {
        if(j==0) {
          if constexpr(Active==1&&Eta!=12)
            vp->flambda_dot_product_f2_acc(output,scales[0].raw(),bytes,coordinates,direct_polynomials);
          else {
            ephemeral_array<F,direct_polynomials> binary;
            for(size_t pos=0;pos<direct_polynomials;++pos)binary[pos]=F::load_dup(coordinates+pos*coordinate_stride);
            vp->flambda_dot_product_f2_acc(output,scales[0].raw(),bytes,binary[0].raw(),direct_polynomials);
          }
          continue;
        }
      } else {
        for(size_t pos=0;pos<first;++pos)if(direct_coefficients[direct_order[pos]][E::monomial_ranks[0]])
          vp->flambda_sum(output,output,scales[pos].raw());
      }
      // The native dot accepts strided x and compact y. Coordinates remain
      // interleaved; swapping the two multiplicands removes the unpack copy.
      if(first<direct_polynomials) {
        if constexpr(Eta==12&&bytes==24) {
          // Only the native consumer needs 24-byte fields.
          // Convert once per completed plane.
          alignas(32) ephemeral_array<F,direct_polynomials> compact;
          for(size_t pos=first;pos<direct_polynomials;++pos)
            compact[pos-first]=F::load_dup(coordinates+pos*coordinate_stride+lane*lane_stride);
          vp->flambda_dot_product_acc(output+j*bytes,compact[0].raw(),bytes,
              scales[first].raw(),direct_polynomials-first);
        } else vp->flambda_dot_product_acc(output+j*bytes,
            coordinates+first*coordinate_stride+lane*lane_stride,coordinate_stride,
            scales[first].raw(),direct_polynomials-first);
      }
    }
  };
  if constexpr(Prover) {
    if constexpr(Eta==12) {
      for(size_t degree=0;degree+1<planes;degree+=2)weight.template operator()<2>(degree);
      if constexpr(planes%2)weight.template operator()<1>(planes-1);
    } else {
      weight.template operator()<1>(0);
      for(size_t degree=1;degree+1<planes;degree+=2)weight.template operator()<2>(degree);
      if constexpr(E::degree%2)weight.template operator()<1>(E::degree);
    }
  } else weight.template operator()<1>(0);
}
template<bool Prover> static void direct_relation(const vole_parameters* vp,void* accumulator,
    const void* inputs,const void* h,const void* weights,bool scattered=false) {
  const auto* in=static_cast<const uint8_t*>(inputs);const auto* gamma=static_cast<const uint8_t*>(weights);
  ephemeral_array<uint8_t,(Prover?E::degree+1:1)*bytes> output;
  for(size_t block=0;block<P::w;++block) {
    direct_block<Prover>(vp,output.data(),in+block*(Prover?2:1)*Eta*bytes,h,
        gamma+block*E::membership_count*bytes,block,scattered);
    vp->bitvec_xor_to(output.size(),accumulator,output.data());
  }
}
static bool direct_symbolic_certificate() {
  std::array<bool,direct_polynomials> seen{};
  for(size_t pos=0;pos<direct_polynomials;++pos) {
    const size_t q=direct_order[pos];if(q>=direct_polynomials||seen[q])return false;seen[q]=true;
    if(pos&&direct_degrees[direct_order[pos-1]]>direct_degrees[q])return false;
  }
  for(size_t rank=1;rank<E::monomial_count;++rank)if(direct_monomials.needed[rank]) {
    const size_t p=direct_monomials.parent[rank],bit=direct_monomials.variable[rank];
    if(p>=rank||!direct_monomials.needed[p]||E::monomials[p]!=(E::monomials[rank]^(size_t{1}<<bit)))return false;
  }
  for(size_t degree=1;degree<E::degree;++degree)for(size_t bit=0;bit<Eta;++bit) {
    size_t at=direct_taylor.offsets[degree][bit];
    for(size_t i=E::zeta_schedule.offsets[bit];i<E::zeta_schedule.offsets[bit+1];++i) {
      const size_t source=E::zeta_schedule.sources[i],dest=E::zeta_schedule.destinations[i];
      if(E::monomials[dest]!=(E::monomials[source]|(size_t{1}<<bit)) ||
          (E::monomials[source]&(size_t{1}<<bit)))return false;
      if(direct_monomials.needed[dest]&&!direct_monomials.needed[source])return false;
      if(direct_monomials.needed[dest]&&direct_monomials.degree[source]>=degree) {
        if(at>=direct_taylor.offsets[degree][bit+1]||direct_taylor.sources[at]!=source*direct_slot||
            direct_taylor.destinations[at]!=dest*direct_slot)return false;
        ++at;
      }
    }
    if(at!=direct_taylor.offsets[degree][bit+1])return false;
  }
  if constexpr(Eta!=12) {
    for(size_t basis=0;basis<E::monomial_count;++basis) {
      std::array<uint8_t,E::monomial_count> x{};x[basis]=1;
      for(size_t bit=Eta;bit-- >0;)
        for(size_t i=E::zeta_schedule.offsets[bit];i<E::zeta_schedule.offsets[bit+1];++i)
          x[E::zeta_schedule.sources[i]]^=x[E::zeta_schedule.destinations[i]];
      for(size_t pos=0;pos<direct_polynomials;++pos) {
        uint8_t bit=0;
        for(size_t i=direct_sparse.offsets[pos];i<direct_sparse.offsets[pos+1];++i)bit^=x[direct_sparse.ranks[i]];
        if(bit!=direct_coefficients[direct_order[pos]][basis])return false;
      }
    }
  }
  for(size_t group=0;group<direct_groups;++group) {
    size_t at=direct_map.offsets[group];
    for(size_t pos=0;pos<direct_polynomials;++pos) {
      uint8_t pattern=0;
      if(at<direct_map.offsets[group+1]&&direct_map.destinations[at]==pos)pattern=direct_map.patterns[at++];
      for(size_t bit=0;bit<6&&6*group+bit<E::monomial_count;++bit) {
        const size_t rank=6*group+bit;
        if(((pattern>>bit)&1u)!=direct_coefficients[direct_order[pos]][rank])return false;
        if(direct_coefficients[direct_order[pos]][rank]&&!direct_monomials.needed[rank])return false;
      }
    }
    if(at!=direct_map.offsets[group+1])return false;
  }
  return true;
}

template<size_t Active> static bool direct_coordinate_certificate(const vole_parameters* vp) {
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
  if constexpr(Eta==10&&Active==2) {
    if(vp->bitvec_xor_to!=bitvec_xor_to_avx2)return true;
    constexpr size_t length=2*E::monomial_count*16;
    alignas(32) std::array<uint8_t,length+64> state,mapped;
    for(size_t basis=0;basis<2*E::monomial_count;++basis) {
      state.fill(0xa5);mapped.fill(0xa5);
      memset(state.data()+32,0,length);
      const size_t lane=basis/E::monomial_count,rank=basis%E::monomial_count;
      for(size_t byte=0;byte<16;++byte)
        state[32+(lane*E::monomial_count+rank)*16+byte]=uint8_t(17*byte+3*basis+1);
      direct_map_l1_pair(mapped.data()+32,state.data()+32,state.data()+32+E::monomial_count*16);
      for(size_t pos=0;pos<direct_polynomials;++pos)for(size_t output_lane=0;output_lane<2;++output_lane)
        for(size_t byte=0;byte<16;++byte) {
          const auto expected=(output_lane==lane&&direct_coefficients[direct_order[pos]][rank])?
              uint8_t(17*byte+3*basis+1):uint8_t{0};
          if(state[32+pos*32+output_lane*16+byte]!=expected)return false;
        }
      for(size_t byte=0;byte<32;++byte)
        if(state[byte]!=0xa5||state[32+length+byte]!=0xa5||mapped[byte]!=0xa5||mapped[32+length+byte]!=0xa5)return false;
    }
    printf("PASS directL1pairedtranspose all772inputbases/all16bytes/bothlanes/dead-buffer-reuse/guards\n");
    return true;
  } else
#endif
  if constexpr(Eta!=12||bytes!=24)return true;
  else {
    constexpr size_t output_bytes=direct_polynomials*Active*direct_slot;
    alignas(32) std::array<uint8_t,E::monomial_count*direct_slot> a{},b{};
    alignas(32) std::array<uint8_t,output_bytes+64> actual,portable;
    auto reference=*vp;reference.bitvec_xor_to=bitvec_xor_to_ref;
    for(size_t basis=0;basis<Active*E::monomial_count;++basis) {
      a.fill(0);b.fill(0);actual.fill(0xa5);portable.fill(0xa5);
      const size_t lane=basis/E::monomial_count,rank=basis%E::monomial_count;
      auto* field=(lane?b.data():a.data())+rank*direct_slot;
      for(size_t j=0;j<bytes;++j)field[j]=uint8_t(17*j+3*basis+1);
      direct_reconstruct<Active>(vp,actual.data()+32,a.data(),b.data());
      direct_reconstruct<Active>(&reference,portable.data()+32,a.data(),b.data());
      if(actual!=portable)return false;
      for(size_t pos=0;pos<direct_polynomials;++pos)
        for(size_t output_lane=0;output_lane<Active;++output_lane)
          for(size_t j=0;j<bytes;++j) {
            const auto expected=(output_lane==lane&&direct_coefficients[direct_order[pos]][rank])?field[j]:uint8_t{0};
            if(actual[32+(pos*Active+output_lane)*direct_slot+j]!=expected)return false;
          }
      for(size_t pos=0;pos<direct_polynomials*Active;++pos)
        for(size_t j=bytes;j<direct_slot;++j)if(actual[32+pos*direct_slot+j])return false;
      for(size_t j=0;j<32;++j)
        if(actual[j]!=0xa5||actual[output_bytes+32+j]!=0xa5)return false;
    }
    printf("PASS direct-coordinate nativeGF192 active=%zu inputbases=%zu exact32B/native-portable/zero-padding/guards\n",Active,Active*E::monomial_count);
    return true;
  }
}
static bool direct_check(const vole_parameters* vp) {
  if(!direct_symbolic_certificate())return false;
  if(!direct_coordinate_certificate<1>(vp)||!direct_coordinate_certificate<2>(vp))return false;
  std::array<uint8_t,P::mu*bytes> h;
  std::array<uint8_t,E::membership_count*bytes> weights;
  for(size_t i=0;i<h.size();++i)h[i]=uint8_t(17*i+29);
  for(size_t i=0;i<weights.size();++i)weights[i]=uint8_t(31*i+7);
  alignas(32) std::array<F,E::monomial_count> scratch;
  std::array<uint8_t,2*Eta*bytes> in{};
  std::array<uint8_t,Eta*bytes> point_input;
  std::array<uint8_t,(E::degree+1)*bytes> actual,expected;
  for(uint16_t point:{uint16_t(0),E::points[P::mu/2],uint16_t((size_t{1}<<Eta)-1)}) {
    for(size_t bit=0;bit<Eta;++bit) {
      in[2*bit*bytes]=(point>>bit)&1u;
      for(size_t j=0;j<bytes;++j)in[(2*bit+1)*bytes+j]=uint8_t(19*bit+13*j+1);
      memcpy(point_input.data()+bit*bytes,in.data()+(2*bit+1)*bytes,bytes);
    }
    prove(vp,expected.data(),in.data(),h.data(),weights.data(),scratch.data());
    direct_block<true>(vp,actual.data(),in.data(),h.data(),weights.data());
    if(actual!=expected)return false;
    verify(vp,expected.data(),point_input.data(),h.data(),weights.data(),scratch.data());
    direct_block<false>(vp,actual.data(),point_input.data(),h.data(),weights.data());
    if(memcmp(actual.data(),expected.data(),bytes))return false;
  }
  F::backend=vp;
  printf("PASS direct polynomial evaluation\n");
  return true;
}
