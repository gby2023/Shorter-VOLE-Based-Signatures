// SD adapter using the public encoding tables in src/ and model-specific
// evaluation schedules. All field operations and matrix
// expansion use SDitH backends. Matrix expansion uses
// the native SDitH AES/Rijndael matrix_rng backend over every column.
#include "new_modeling_relation.h"
#include "new_modeling_profile.h"
#include "sdith_algebra.h"
#include "vole_private.h"
#include "new_modeling_kernels.h"
#include "new_modeling_constraints.hpp"

#include <array>
#include <algorithm>
#include <cassert>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <memory>
#include <type_traits>
#include <utility>

namespace {
// Temporary secret field values must not persist in thread-local storage.
// The compiler barrier keeps the zero stores observable under optimization.
template<typename T,size_t N> struct ephemeral_array : std::array<T,N> {
  ephemeral_array()=default;
  ephemeral_array(const ephemeral_array&)=delete;
  ephemeral_array& operator=(const ephemeral_array&)=delete;
  ~ephemeral_array() {
    void* ptr=this->data();
#if defined(__GNUC__) || defined(__clang__)
    memset(ptr,0,N*sizeof(T));
    __asm__ volatile(""::"r"(ptr):"memory");
#else
    volatile uint8_t* p=static_cast<volatile uint8_t*>(ptr);
    for(size_t i=0;i<N*sizeof(T);++i)p[i]=0;
#endif
  }
};
// The only arithmetic interface: SDitH's selected gf128/gf192/gf256 table.
template <size_t Bytes> struct native_storage { flambda_max_t value; };
template <> struct native_storage<16> { gf128 value; };
template <> struct native_storage<24> { gf192 value; };
template <size_t Bytes> struct native_field {
  // L1 uses the native 16-byte gf128 carrier; L3/L5 keep the native maximum
  // carrier. Buffer bases remain 32-byte aligned, and every native gf128
  // element retains its required 16-byte alignment.
  native_storage<Bytes> storage;
  uint8_t* raw() { return reinterpret_cast<uint8_t*>(&storage); }
  const uint8_t* raw() const { return reinterpret_cast<const uint8_t*>(&storage); }
  inline static thread_local const vole_parameters* backend = nullptr;
  static native_field set_zero() {
    native_field out{}; return out;
  }
  static native_field load_dup(const void* in) {
    native_field out{}; memcpy(out.raw(), in, Bytes); return out;
  }
  void store1(void* out) const { memcpy(out, raw(), Bytes); }
  native_field& operator+=(const native_field& rhs) {
    backend->flambda_sum(raw(), raw(), rhs.raw()); return *this;
  }
  native_field operator+(const native_field& rhs) const {
    native_field out{};
    backend->flambda_sum(out.raw(), raw(), rhs.raw()); return out;
  }
  native_field times_bit(uint8_t bit) const {
    native_field out{}, b = set_zero(); b.raw()[0] = bit & 1u;
    backend->flambda_product_f2(out.raw(), raw(), b.raw());
    return out;
  }
  void add_bit_multiple(const native_field& rhs, uint8_t bit) {
    backend->ct.bitvec_xor_to_masked(raw(), Bytes, rhs.raw(),
                                    backend->ct.mask_eq(bit & 1u, 1));
  }
};

template <size_t Eta> struct profile;
template <> struct profile<10> {
  static constexpr size_t eta = 10;
  static constexpr size_t lambda = 128;
  static constexpr size_t n = 16896, w = 44, r = 392, mu = 384;
};
template <> struct profile<11> {
  static constexpr size_t eta = 11;
  static constexpr size_t lambda = 192;
  static constexpr size_t n = 31900, w = 58, r = 536, mu = 550;
};
template <> struct profile<12> {
  static constexpr size_t eta = 12;
  static constexpr size_t lambda = 256;
  static constexpr size_t n = 26255, w = 89, r = 736, mu = 295;
};
// L3 instance with eta = 12 and encoding degree = 3.
template <> struct profile<13> {
  static constexpr size_t eta = 12, lambda = 192;
  static constexpr size_t n = 20160, w = 70, r = 576, mu = 288;
};
template <size_t Profile> struct model : profile<Profile> {
  using P = profile<Profile>;
  static constexpr size_t Eta=P::eta;
  using E = new_modeling::constraints::encoding<Eta,P::mu>;
  static constexpr size_t bytes = P::lambda / 8;
  using F = native_field<bytes>;
  static constexpr size_t limbs = (P::r + 8 * bytes - 1) / (8 * bytes);

  static F multiply(const F& x, const F& y) {
    F out{};
    F::backend->flambda_product(out.raw(), x.raw(), y.raw());
    return out;
  }
  static void multiply_pair(const F& x, const F& a, const F& b, F& y, F& z) {
    y = F::set_zero();
    z = F::set_zero();
    F::backend->flambda_product(y.raw(), x.raw(), a.raw());
    F::backend->flambda_product(z.raw(), x.raw(), b.raw());
  }

  static void keygen(const vole_parameters* vp, void* out_y, void* out_witness,
                     const void* secret_seed, const void* public_seed) {
    F::backend = vp;
    matrix_rng_t h;
    vp->matrix_prg.matrix_rng_init(&h, public_seed, P::r);
    constexpr size_t cipher_bytes = P::lambda == 128 ? 16 : 32;
    alignas(32) std::array<uint8_t, ((P::r + 8*cipher_bytes-1)/(8*cipher_bytes))*cipher_bytes> column;
    std::array<F, limbs> y;
    y.fill(F::set_zero());
    auto* witness = static_cast<uint8_t*>(out_witness);
    memset(witness, 0, (P::w * Eta + 7) / 8);
    // Exact existing SHAKE(seed || LE32(counter) || 0x58) position stream.
    ephemeral_array<uint8_t, 32> stream;
    size_t offset = stream.size();
    uint32_t counter = 0;
    const auto next_byte = [&]() -> uint8_t {
      if (offset == stream.size()) {
        const uint8_t domain = 0x58;
        uint8_t ctr[4];
        for (size_t j = 0; j < 4; ++j) ctr[j] = static_cast<uint8_t>(counter >> (8 * j));
        ++counter;
        ephemeral_array<xof_ctx, 1> ctx;
        vp->xof.xof_init_and_seed(ctx.data(), secret_seed, bytes);
        vp->xof.xof_seed(ctx.data(), ctr, sizeof(ctr));
        vp->xof.xof_seed(ctx.data(), &domain, 1);
        vp->xof.xof_finalize_and_output(ctx.data(), stream.data(), stream.size());
        offset = 0;
      }
      return stream[offset++];
    };
    constexpr uint64_t limit = ((uint64_t{1} << 32) / P::mu) * P::mu;
    for (size_t i = 0; i < P::w; ++i) {
      uint32_t draw;
      do {
        draw = 0;
        for (size_t j = 0; j < 4; ++j) draw |= uint32_t(next_byte()) << (8 * j);
      } while (uint64_t(draw) >= limit);
      uint32_t quotient, position;
      vp->ct.div_rem_u32(&quotient, &position, draw, P::mu);
      uint16_t point = 0;
      // Fixed-address selection of the existing ordered representative table.
      for (size_t j = 0; j < P::mu; ++j) {
        const uint16_t mask = static_cast<uint16_t>(vp->ct.mask_eq(j, position));
        point ^= E::points[j] & mask;
      }
      vp->ct.bitvec_xoru32(witness, (P::w * Eta + 7) / 8, i * Eta, Eta, point);
      vp->matrix_prg.matrix_rng_get_row(&h, column.data(), i * P::mu + position);
      for (size_t limb = 0; limb < limbs; ++limb)
        y[limb] += F::load_dup(column.data() + limb * bytes);
    }
    auto* output = static_cast<uint8_t*>(out_y);
    for (size_t limb = 0; limb < limbs; ++limb) y[limb].store1(output + limb * bytes);
  }

  static void fold(const vole_parameters* vp, void* out_h, void* out_y,
                   const void* challenge, const void* seed, const void* public_y) {
    matrix_rng_t h;
    vp->matrix_prg.matrix_rng_init(&h, seed, P::r);
    alignas(32) std::array<uint8_t, limbs * bytes> padded_y = {};
    memcpy(padded_y.data(), public_y, P::r / 8);
    vp->flambda_dot_product(out_y, padded_y.data(), challenge, limbs);
    alignas(32) std::array<uint8_t, ((P::r + 63)/64) * bytes> prepared;
    vp->matrix_prg.matrix_rng_preprocess_chall(&h, prepared.data(), challenge);
    // Generate all n columns through the native fused kernel: no identity prefix.
    vp->matrix_prg.matrix_rng_rows_times_chall(&h, out_h, prepared.data(), 0, P::n);
  }

  static uint8_t* fold_relation_storage(void* scratch) {
    return reinterpret_cast<uint8_t*>((reinterpret_cast<uintptr_t>(scratch)+31)&~uintptr_t(31));
  }
  static bool uses_scattered_fold(const vole_parameters* vp) {
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(Eta==11)
      return vp->bitvec_xor_to==bitvec_xor_to_avx2&&
          vp->flambda_dot_product==gf192_flambda_dot_product_pclmul&&
          vp->matrix_prg.matrix_rng_rows_times_chall==matrix_rng_rows_times_chall_rijndael256_cat3_avx;
#endif
    return false;
  }
  static void fold_for_relation(const vole_parameters* vp,void* out_y,
      const void* challenge,const void* seed,const void* public_y,void* scratch) {
    static_assert(Eta==11&&bytes==24);
    uint8_t* storage=fold_relation_storage(scratch);
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if(uses_scattered_fold(vp)) {
      matrix_rng_t h;
      vp->matrix_prg.matrix_rng_init(&h,seed,P::r);
      alignas(32) std::array<uint8_t,limbs*bytes> padded_y{};
      memcpy(padded_y.data(),public_y,P::r/8);
      vp->flambda_dot_product(out_y,padded_y.data(),challenge,limbs);
      alignas(32) std::array<uint8_t,((P::r+63)/64)*bytes> prepared;
      vp->matrix_prg.matrix_rng_preprocess_chall(&h,prepared.data(),challenge);
      new_modeling_fold_rows192_avx2(
          &h,storage,prepared.data(),0,P::n,fold_destinations32.data());
      return;
    }
#endif
    fold(vp,storage,out_y,challenge,seed,public_y);
  }

  static void reference_coefficients(F* anf, const void* folded_h, const void* weights) {
    std::array<F, P::mu> values;
    const auto* h = static_cast<const uint8_t*>(folded_h);
    for (size_t j = 0; j < P::mu; ++j) values[j] = F::load_dup(h + j * bytes);
    E::template reconstruct_compact_fixed<P::mu>(values.data(), anf);
    std::array<F, size_t{1} << E::membership_count> by_label;
    by_label[0] = F::set_zero();
    const auto* gamma = static_cast<const uint8_t*>(weights);
    for (size_t label = 1; label < by_label.size(); ++label) {
      const size_t bit = std::countr_zero(label);
      by_label[label] = by_label[label & (label - 1)] + F::load_dup(gamma + bit * bytes);
    }
    for (size_t rank = 0; rank < E::monomial_count; ++rank)
      anf[rank] += by_label[E::membership_coefficients()[rank]];
  }


  struct xor_run { uint16_t source,destination,count; };
  struct xor_runs {
    std::array<uint16_t, Eta+1> offsets{};
    std::array<xor_run, E::zeta_edge_count> runs{};
    static constexpr xor_runs make() {
      xor_runs out{};
      size_t used=0;
      for(size_t bit=0;bit<Eta;++bit) {
        out.offsets[bit]=static_cast<uint16_t>(used);
        size_t pos=E::zeta_schedule.offsets[bit];
        const size_t end=E::zeta_schedule.offsets[bit+1];
        while(pos<end) {
          const auto source=E::zeta_schedule.sources[pos];
          const auto destination=E::zeta_schedule.destinations[pos];
          size_t count=1;
          while(pos+count<end && E::zeta_schedule.sources[pos+count]==source+count &&
                E::zeta_schedule.destinations[pos+count]==destination+count) ++count;
          out.runs[used++]={source,destination,static_cast<uint16_t>(count)};
          pos+=count;
        }
      }
      out.offsets[Eta]=static_cast<uint16_t>(used);
      return out;
    }
    constexpr bool valid() const {
      for(size_t bit=0;bit<Eta;++bit) {
        size_t pos=E::zeta_schedule.offsets[bit];
        for(size_t i=offsets[bit];i<offsets[bit+1];++i) {
          const auto& r=runs[i];
          if(!r.count || !(r.source+r.count<=r.destination || r.destination+r.count<=r.source)) return false;
          for(size_t j=0;j<r.count;++j,++pos) {
            if(r.source+j!=E::zeta_schedule.sources[pos] || r.destination+j!=E::zeta_schedule.destinations[pos]) return false;
            if((E::monomials[r.source+j] & (size_t{1}<<bit)) ||
               !(E::monomials[r.destination+j] & (size_t{1}<<bit))) return false;
          }
        }
        if(pos!=E::zeta_schedule.offsets[bit+1]) return false;
      }
      return true;
    }
  };
  inline static constexpr xor_runs runs=xor_runs::make();
  static_assert(runs.valid(), "Batched XOR must cover the unchanged public zeta edges exactly");
  static_assert(sizeof(F)==bytes);
  static_assert(E::monomial_ranks[0]==0);

  template<size_t Stride> struct byte_zeta_schedule {
    static_assert((E::monomial_count-1)*Stride<=UINT16_MAX);
    std::array<uint16_t,E::zeta_edge_count> destinations{},sources{};
  };
  template<size_t Stride> inline static constexpr auto byte_zeta=[] {
    byte_zeta_schedule<Stride> out{};
    for(size_t i=0;i<E::zeta_edge_count;++i) {
      out.destinations[i]=uint16_t(E::zeta_schedule.destinations[i]*Stride);
      out.sources[i]=uint16_t(E::zeta_schedule.sources[i]*Stride);
    }
    return out;
  }();
  inline static constexpr auto byte_horner32=[] {
    auto out=E::horner_schedule;
    static_assert((E::monomial_count-1)*32<=UINT16_MAX);
    for(size_t i=0;i<E::horner_edge_count;++i) {
      out.destinations[i]=uint16_t(out.destinations[i]*32);
      out.sources[i]=uint16_t(out.sources[i]*32);
    }
    return out;
  }();
  static_assert([] {
    for(size_t bit=0;bit<Eta;++bit) {
      std::array<bool,E::monomial_count> used{};
      for(size_t i=E::horner_schedule.offsets[bit];i<E::horner_schedule.offsets[bit+1];++i) {
        const auto d=E::horner_schedule.destinations[i],s=E::horner_schedule.sources[i];
        if(used[d]||used[s])return false;
        used[d]=used[s]=true;
      }
    }
    return true;
  }());
  inline static constexpr auto byte_horner64=[] {
    auto out=byte_horner32;
    static_assert((E::monomial_count-1)*64<=UINT16_MAX);
    for(size_t i=0;i<E::horner_edge_count;++i) {
      out.destinations[i]=uint16_t(out.destinations[i]*2);
      out.sources[i]=uint16_t(out.sources[i]*2);
    }
    return out;
  }();
  template<size_t Stride> inline static constexpr auto degree_byte_offsets=[] {
    static_assert((E::monomial_count-1)*Stride<=UINT16_MAX);
    auto out=E::degree_rank_schedule.ranks;
    for(auto& rank:out)rank=uint16_t(rank*Stride);
    return out;
  }();

  inline static constexpr size_t secondary_point_count=[] {
    size_t count=0;
    if constexpr(Eta!=12)
      for(size_t point=0;point<P::mu;++point)
        count+=E::split_scatter.secondary_offsets[point]!=E::split_scatter.secondary_offsets[point+1];
    return count;
  }();
  inline static constexpr auto secondary_points=[] {
    std::array<uint16_t,secondary_point_count> out{};size_t pos=0;
    if constexpr(Eta!=12)
      for(size_t point=0;point<P::mu;++point)
        if(E::split_scatter.secondary_offsets[point]!=E::split_scatter.secondary_offsets[point+1])
          out[pos++]=uint16_t(point);
    return out;
  }();
  static_assert(Eta==12||secondary_point_count==(Eta==10?28:48));
  static_assert([] {
    size_t pos=0;
    if constexpr(Eta!=12)
      for(size_t point=0;point<P::mu;++point)
        if(E::split_scatter.secondary_offsets[point]!=E::split_scatter.secondary_offsets[point+1]) {
          if(pos>=secondary_point_count||secondary_points[pos++]!=point)return false;
        }
    return pos==secondary_point_count;
  }());

  inline static constexpr auto fold_destinations32=[] {
    std::array<uint32_t,Eta==11?P::n:1> out{};
    if constexpr(Eta==11) {
      static_assert(P::n==P::w*P::mu&&P::mu==550&&E::monomial_count==562);
      for(size_t block=0;block<P::w;++block)
        for(size_t point=0;point<P::mu;++point)
          out[block*P::mu+point]=uint32_t((block*E::monomial_count+
              E::split_scatter.primary_dest[point])*32);
    }
    return out;
  }();
  struct primary_secondary_schedule {
    std::array<uint16_t,48> sources{};
    std::array<uint16_t,49> boundaries{};
    std::array<uint16_t,84> destinations{};
    bool valid=true;
  };
  inline static constexpr auto primary_secondary=[] {
    primary_secondary_schedule out{};
    if constexpr(Eta==11) {
      static_assert(secondary_point_count==48&&E::secondary_count==84);
      for(size_t i=0;i<48;++i) {
        const auto point=secondary_points[i];
        out.sources[i]=uint16_t(32*E::split_scatter.primary_dest[point]);
        out.boundaries[i]=E::split_scatter.secondary_offsets[point];
        out.valid&=i==0||out.boundaries[i]==E::split_scatter.secondary_offsets[secondary_points[i-1]+1];
      }
      out.boundaries[48]=E::split_scatter.secondary_offsets[P::mu];
      out.valid&=out.boundaries[0]==0&&out.boundaries[48]==84;
      for(size_t i=0;i<84;++i) {
        out.destinations[i]=uint16_t(32*E::split_scatter.secondary_dest[i]);
        for(auto source:out.sources)out.valid&=source!=out.destinations[i];
      }
    }
    return out;
  }();
  static_assert(primary_secondary.valid,"Secondary updates must preserve every primary source");

  static constexpr const auto& dense_patterns() {
    static_assert(Eta==12);
    constexpr size_t group_bits=6,groups=(P::mu+group_bits-1)/group_bits;
    using schedule=std::array<std::array<uint8_t,E::monomial_count>,groups>;
    static constexpr schedule patterns=[=] {
      schedule out{};
      for(size_t group=0;group<groups;++group) {
        const size_t first=group*group_bits;
        const size_t bits=std::min(group_bits,P::mu-first);
        const size_t word=first/64,shift=first%64;
        const uint64_t mask=(uint64_t{1}<<bits)-1;
        for(size_t rank=0;rank<E::monomial_count;++rank) {
          uint64_t value=E::reconstruction_rows[rank][word]>>shift;
          if(shift+bits>64)value|=E::reconstruction_rows[rank][word+1]<<(64-shift);
          out[group][rank]=uint8_t(value&mask);
        }
      }
      return out;
    }();
    return patterns;
  }

  static constexpr const auto& dense_combined_patterns() {
    static_assert(Eta==12);
    static_assert(P::mu%6+E::membership_count<=6);
    static_assert((P::mu+5)/6==(P::mu+E::membership_count+5)/6);
    static constexpr auto patterns=[] {
      auto out=dense_patterns();
      for(size_t rank=0;rank<E::monomial_count;++rank)
        out.back()[rank]^=uint8_t(E::membership_coefficients()[rank]<<(P::mu%6));
      return out;
    }();
    return patterns;
  }

  static constexpr const auto& dense_offsets() {
    static_assert(Eta==12);
    constexpr size_t bits=6,groups=(P::mu+bits-1)/bits;
    using schedule=std::array<uint32_t,E::monomial_count*groups>;
    static constexpr schedule offsets=[] {
      schedule out{};const auto& patterns=dense_patterns();
      for(size_t rank=0;rank<E::monomial_count;++rank)
        for(size_t group=0;group<groups;++group)
          out[rank*groups+group]=uint32_t((group*(size_t{1}<<bits)+patterns[group][rank])*32);
      return out;
    }();
    return offsets;
  }

  template <typename T>
  static __attribute__((always_inline)) inline void reconstruct(const vole_parameters* vp, const T* values, T* anf) {
    if constexpr(Eta==12) {
      // Same public M4RM matrix. Build each subset table with six native bulk
      // XORs, then gather one public-indexed row and XOR the whole coefficient
      // vector once, instead of thousands of indirect scalar field additions.
      constexpr size_t group_bits=6,table_size=size_t{1}<<group_bits;
      const auto& patterns=dense_patterns();
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
      if constexpr(sizeof(T)==32||sizeof(T)==64) {
        if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
          new_modeling_m4rm6_indexed_avx2(anf,values,reinterpret_cast<const uint8_t*>(patterns.data()),
              P::mu,E::monomial_count,sizeof(T));
          return;
        }
      }
#endif
      std::array<T,table_size> table;
      std::array<T,E::monomial_count> gathered;
      constexpr size_t groups=(P::mu+group_bits-1)/group_bits;
      for(size_t group=0;group<groups;++group) {
        {
          const size_t first=group*group_bits;
          const size_t bits=std::min(group_bits,P::mu-first);
          table[0]=T::set_zero();
          for(size_t bit=0;bit<bits;++bit) {
            const size_t half=size_t{1}<<bit;
            std::fill_n(table.data()+half,half,values[first+bit]);
            vp->bitvec_xor_to(half*sizeof(T),table.data()+half,table.data());
          }
          for(size_t rank=0;rank<E::monomial_count;++rank)
            gathered[rank]=table[patterns[group][rank]];
        }
        if(group==0) {
          std::copy(gathered.begin(),gathered.end(),anf);
        } else {
          vp->bitvec_xor_to(sizeof(gathered),anf,gathered.data());
        }
      }
    } else {
      for(const auto rank:E::template uncovered_ranks<P::mu>) anf[rank]=T::set_zero();
      for(size_t point=0;point<P::mu;++point) anf[E::split_scatter.primary_dest[point]]=values[point];
      for(const auto point:secondary_points)
        for(size_t pos=E::split_scatter.secondary_offsets[point];pos<E::split_scatter.secondary_offsets[point+1];++pos)
          anf[E::split_scatter.secondary_dest[pos]]+=values[point];
      for(size_t bit=0;bit<Eta;++bit) {
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
        if constexpr(sizeof(T)==48||sizeof(T)==64) if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
          const auto first=E::zeta_schedule.offsets[bit];
          new_modeling_xor_offsets_fields_avx2(anf,sizeof(T),byte_zeta<sizeof(T)>.destinations.data()+first,
              byte_zeta<sizeof(T)>.sources.data()+first,E::zeta_schedule.offsets[bit+1]-first);
          continue;
        }
#endif
        for(size_t i=runs.offsets[bit];i<runs.offsets[bit+1];++i) {
          const auto& r=runs.runs[i];
          vp->bitvec_xor_to(r.count*sizeof(T),anf+r.destination,anf+r.source);
        }
      }
    }
  }

#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
  // Use the same ISA only after SDitH has selected its AVX2 backend. No field
  // kernel is supplied here: this lets the compiler move native 32-byte values
  // at their natural vector width inside the reconstruction schedule.
  template <typename T>
  __attribute__((target("avx2"),noinline))
  static void reconstruct_avx2(const vole_parameters* vp,const T* values,T* anf) {
    reconstruct(vp,values,anf);
  }
#endif

  static void coefficients(F* anf, const void* folded_h, const void* weights) {
    const auto* vp=F::backend;
    NEW_MODELING_PROFILE_START(reconstruction_timer);
    std::array<F,P::mu> values;
    const auto* h=static_cast<const uint8_t*>(folded_h);
    for(size_t j=0;j<P::mu;++j) values[j]=F::load_dup(h+j*bytes);
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if(vp->bitvec_xor_to==bitvec_xor_to_avx2) reconstruct_avx2(vp,values.data(),anf);
    else reconstruct(vp,values.data(),anf);
#else
    reconstruct(vp,values.data(),anf);
#endif
    NEW_MODELING_PROFILE_END(reconstruction_timer,NEW_MODELING_DETAIL_RECONSTRUCTION);
    add_memberships(anf,weights);
  }

  static void add_memberships(F* anf,const void* weights) {
    const auto* vp=F::backend;
    NEW_MODELING_PROFILE_START(membership_timer);
    std::array<F,size_t{1}<<E::membership_count> by_label;
    by_label[0]=F::set_zero();
    const auto* gamma=static_cast<const uint8_t*>(weights);
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if(vp->bitvec_xor_to==bitvec_xor_to_avx2)
      new_modeling_subset_sums_avx2(by_label.data(),weights,E::membership_count,sizeof(F));
    else
#endif
    for(size_t label=1;label<by_label.size();++label) {
      const size_t bit=std::countr_zero(label);
      by_label[label]=by_label[label & (label-1)]+F::load_dup(gamma+bit*bytes);
    }
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if(bytes!=24&&vp->bitvec_xor_to==bitvec_xor_to_avx2) {
      struct label_plan {
        std::array<uint16_t,E::monomial_count> ranks{};
        std::array<uint16_t,(size_t{1}<<E::membership_count)+1> offsets{};
      };
      static constexpr auto plan=[] {
        label_plan out{};size_t pos=0;
        for(size_t label=1;label<(size_t{1}<<E::membership_count);++label) {
          out.offsets[label]=pos;
          for(size_t rank=0;rank<E::monomial_count;++rank)
            if(E::membership_coefficients()[rank]==label)out.ranks[pos++]=rank;
        }
        out.offsets[size_t{1}<<E::membership_count]=pos;
        return out;
      }();
      new_modeling_xor_label_groups_avx2(anf,sizeof(F),by_label.data(),plan.ranks.data(),
          plan.offsets.data(),size_t{1}<<E::membership_count);
      NEW_MODELING_PROFILE_END(membership_timer,NEW_MODELING_DETAIL_MEMBERSHIP);
      return;
    }
#endif
    std::array<F,E::monomial_count> additions;
    for(size_t rank=0;rank<E::monomial_count;++rank) additions[rank]=by_label[E::membership_coefficients()[rank]];
    vp->bitvec_xor_to(sizeof(additions),anf,additions.data());
    NEW_MODELING_PROFILE_END(membership_timer,NEW_MODELING_DETAIL_MEMBERSHIP);
  }

  // The model prover caches monomial products, then sums by total degree.
  // Cache entries follow the fixed degree permutation.
  inline static constexpr auto degree_position=[] {
    std::array<uint16_t,E::monomial_count> out{};
    for(size_t pos=0;pos<E::monomial_count;++pos)
      out[E::degree_rank_schedule.ranks[pos]]=uint16_t(pos);
    return out;
  }();
  // Internal scratch coordinates only: the public monomial order is unchanged.
  inline static constexpr auto degree_ordered_zeta32=[] {
    auto out=byte_zeta<32>;
    for(size_t i=0;i<E::zeta_edge_count;++i) {
      out.sources[i]=uint16_t(degree_position[byte_zeta<32>.sources[i]/32]*32);
      out.destinations[i]=uint16_t(degree_position[byte_zeta<32>.destinations[i]/32]*32);
    }
    return out;
  }();
  struct monomial_cache_plan {
    std::array<uint16_t,E::product_count> left{},right{};
    bool valid=true;
  };
  inline static constexpr auto cache_plan=[] {
    monomial_cache_plan out{};std::array<bool,E::product_count> seen{};
    for(size_t bit=0;bit<Eta;++bit)
      out.valid&=degree_position[E::monomial_ranks[size_t{1}<<bit]]==bit+1;
    for(size_t i=0;i<E::product_count;++i) {
      const size_t d=degree_position[E::product_schedule.destinations[i]];
      const size_t j=d-Eta-1;
      if(d<Eta+1||j>=E::product_count||seen[j]){out.valid=false;continue;}
      seen[j]=true;
      out.left[j]=degree_position[E::product_schedule.left_sources[i]];
      out.right[j]=degree_position[E::product_schedule.right_sources[i]];
      out.valid&=out.left[j]<d&&out.right[j]<d;
      out.valid&=out.right[j]>=1&&out.right[j]<=Eta;
    }
    return out;
  }();
  static_assert(cache_plan.valid);
  inline static constexpr auto striped_cache_position=[] {
    std::array<uint16_t,E::monomial_count> out{};
    for(size_t degree=0;degree<=E::degree;++degree) {
      const size_t begin=E::degree_rank_schedule.offsets[degree];
      const size_t end=E::degree_rank_schedule.offsets[degree+1];
      size_t next=begin;
      for(size_t lane=0;lane<3;++lane)
        for(size_t pos=begin+lane;pos<end;pos+=3)out[pos]=uint16_t(next++);
    }
    return out;
  }();
  inline static constexpr auto striped_cache_plan=[] {
    monomial_cache_plan out{};std::array<bool,E::product_count> seen{};
    for(size_t i=0;i<E::product_count;++i) {
      const size_t logical=degree_position[E::product_schedule.destinations[i]];
      const size_t d=striped_cache_position[logical],j=d-Eta-1;
      if(d<Eta+1||j>=E::product_count||seen[j]){out.valid=false;continue;}
      seen[j]=true;
      out.left[j]=striped_cache_position[degree_position[E::product_schedule.left_sources[i]]];
      out.right[j]=striped_cache_position[degree_position[E::product_schedule.right_sources[i]]];
      out.valid&=out.left[j]<d&&out.right[j]<d&&out.right[j]>=1&&out.right[j]<=Eta;
    }
    std::array<bool,E::monomial_count> used{};
    for(auto pos:striped_cache_position) {
      out.valid&=pos<E::monomial_count&&!used[pos];used[pos]=true;
    }
    return out;
  }();
  static_assert(striped_cache_plan.valid);

  struct monomial_cache_run { uint16_t destination,left,right,count; };
  struct monomial_cache_run_plan {
    std::array<monomial_cache_run,E::product_count> runs{};
    uint16_t count=0;
    bool valid=true;
  };
  // The model's existing product order consists of contiguous parent prefixes
  // with a fixed singleton factor. Compile each prefix as a separate fixed-size
  // loop; the original native field callback and every operand are unchanged.
  inline static constexpr auto cache_run_plans=[] {
    std::array<monomial_cache_run_plan,2> out{};
    for(size_t layout=0;layout<2;++layout) {
      const auto& original=layout?striped_cache_plan:cache_plan;
      auto& plan=out[layout];size_t pos=0;
      while(pos<E::product_count) {
        const size_t begin=pos,left=original.left[pos],right=original.right[pos];
        ++pos;
        while(pos<E::product_count&&original.right[pos]==right&&
              original.left[pos]==left+pos-begin)++pos;
        plan.runs[plan.count++]={uint16_t(Eta+1+begin),uint16_t(left),
            uint16_t(right),uint16_t(pos-begin)};
      }
      pos=0;
      for(size_t i=0;i<plan.count;++i) {
        const auto& run=plan.runs[i];plan.valid&=run.count!=0;
        for(size_t j=0;j<run.count;++j,++pos)
          plan.valid&=pos<E::product_count&&run.destination+j==Eta+1+pos&&
              original.left[pos]==run.left+j&&original.right[pos]==run.right&&
              run.left+j<run.destination+j&&run.right<run.destination+j;
      }
      plan.valid&=pos==E::product_count;
    }
    return out;
  }();
  static_assert(cache_run_plans[0].valid&&cache_run_plans[1].valid);

  template<bool CacheStriped,size_t I>
  static void generate_cache_run(const vole_parameters* vp,F* products) {
    constexpr auto run=cache_run_plans[CacheStriped?1:0].runs[I];
    auto* destination=products+run.destination;
    const auto* parent=products+run.left;
    const auto* singleton=products+run.right;
    const auto* end=destination+run.count;
    for(;destination!=end;++destination,++parent)
      vp->flambda_product(destination->raw(),parent->raw(),singleton->raw());
  }
  template<bool CacheStriped,size_t... I>
  static void generate_cache_runs(const vole_parameters* vp,F* products,std::index_sequence<I...>) {
    (generate_cache_run<CacheStriped,I>(vp,products),...);
  }

  struct dense_layout_t {
    std::array<uint16_t,E::monomial_count> position{};
    bool valid=true;
  };
  inline static constexpr auto dense_layout=[] {
    dense_layout_t out{};
    if constexpr(Eta==12) {
      // Keep the established native scratch layout for Horner evaluation.
      constexpr std::array<unsigned,8> high_masks{0,1,2,4,3,5,6,7};
      size_t pos=0;
      for(const auto high:high_masks)for(size_t degree=0;degree<=3;++degree)
        for(size_t low=0;low<512;++low)
          if(size_t(std::popcount(low))==degree&&degree+std::popcount(high)<=3)
            out.position[E::monomial_ranks[low|(high<<9)]]=uint16_t(pos++);
      out.valid=pos==E::monomial_count;
    } else out.position=degree_position;
    std::array<bool,E::monomial_count> seen{};
    for(const auto pos:out.position) {
      out.valid&=pos<E::monomial_count&&!seen[pos];seen[pos]=true;
    }
    return out;
  }();
  static_assert(dense_layout.valid);
  inline static constexpr auto dense_zeta32=[] {
    auto out=byte_zeta<32>;
    if constexpr(Eta==12)for(size_t i=0;i<E::zeta_edge_count;++i) {
      out.sources[i]=uint16_t(dense_layout.position[E::zeta_schedule.sources[i]]*32);
      out.destinations[i]=uint16_t(dense_layout.position[E::zeta_schedule.destinations[i]]*32);
    }
    return out;
  }();
  // The existing cubic support partitions into disjoint truncated cubes for
  // each consecutive triple. Evaluate with the degree-three Taylor kernel.
  struct dense_taylor3_plan_t {
    std::array<uint16_t,8> full{};
    std::array<uint16_t,9*7> quadratic{};
    std::array<uint16_t,36*4> linear{};
    bool valid=true;
  };
  inline static constexpr auto dense_taylor3_plans=[] {
    std::array<dense_taylor3_plan_t,4> plans{};
    if constexpr(Eta==12)for(size_t group=0;group<4;++group) {
      auto& plan=plans[group];size_t nf=0,nq=0,nl=0;
      const size_t shift=3*group,mask=size_t{7}<<shift;
      std::array<bool,E::monomial_count> used{};
      const auto insert=[&](auto& out,size_t index,size_t base,size_t max_degree) {
        size_t pos=0;
        for(size_t local=0;local<8;++local)if(size_t(std::popcount(local))<=max_degree) {
          const auto rank=E::monomial_ranks[base|(local<<shift)];
          plan.valid&=rank<E::monomial_count&&!used[rank];used[rank]=true;
          const size_t count=max_degree==3?8:(max_degree==2?7:4);
          out[index*count+pos++]=uint16_t(32*dense_layout.position[rank]);
        }
      };
      for(const auto base:E::monomials)if(!(base&mask)) {
        const auto degree=std::popcount(base);
        if(degree==0)insert(plan.full,nf++,base,3);
        if(degree==1)insert(plan.quadratic,nq++,base,2);
        if(degree==2)insert(plan.linear,nl++,base,1);
      }
      plan.valid&=nf==1&&nq==9&&nl==36;
      // Each original layer occurs exactly once, in the original orientation.
      for(size_t local_bit=0;local_bit<3;++local_bit) {
        const size_t bit=shift+local_bit;
        std::array<uint16_t,E::monomial_count> expected{},actual{};
        expected.fill(UINT16_MAX);actual.fill(UINT16_MAX);
        for(size_t i=E::zeta_schedule.offsets[bit];i<E::zeta_schedule.offsets[bit+1];++i)
          expected[dense_layout.position[E::zeta_schedule.sources[i]]]=
              dense_layout.position[E::zeta_schedule.destinations[i]];
        const auto edges=[&](const auto& data,size_t count,size_t max_degree) {
          const size_t width=max_degree==3?8:(max_degree==2?7:4);
          for(size_t i=0;i<count;++i) {
            size_t a=0;
            for(size_t m=0;m<8;++m)if(size_t(std::popcount(m))<=max_degree) {
              if(!(m&(size_t{1}<<local_bit))&&size_t(std::popcount(m))<max_degree) {
                size_t b=0;
                for(size_t n=0;n<(m|(size_t{1}<<local_bit));++n)
                  b+=size_t(std::popcount(n))<=max_degree;
                const auto source=data[i*width+a]/32,dest=data[i*width+b]/32;
                plan.valid&=actual[source]==UINT16_MAX;actual[source]=dest;
              }
              ++a;
            }
          }
        };
        edges(plan.full,1,3);edges(plan.quadratic,9,2);edges(plan.linear,36,1);
        plan.valid&=expected==actual;
      }
    }
    return plans;
  }();
  static_assert([] {for(const auto& plan:dense_taylor3_plans)if(!plan.valid)return false;return true;}());
  struct monomial_workspace {
    ephemeral_array<F,E::monomial_count> products,ordered;
  };
  struct no_monomial_workspace {};
  template<bool Prover> using relation_monomial_workspace=
      std::conditional_t<Prover,monomial_workspace,no_monomial_workspace>;

  template<bool DegreeOrdered=false,bool PointOnly=false,bool DenseOrdered=false,bool CacheStriped=false>
  static void evaluate_monomials(const vole_parameters* vp,const void* coefficients,
      const F* tags,F* output,size_t coefficient_stride=bytes,monomial_workspace* workspace=nullptr) {
    // Complete model basis, followed by exactly one weighted product for
    // each nonconstant monomial. No factor contractions are performed.
    if(!workspace) {
      monomial_workspace local;
      evaluate_monomials<DegreeOrdered,PointOnly,DenseOrdered,CacheStriped>(vp,coefficients,tags,output,coefficient_stride,&local);
      return;
    }
    if constexpr(Eta==11&&!CacheStriped&&!PointOnly&&!DegreeOrdered&&!DenseOrdered)
      if(coefficient_stride==32) {
        evaluate_monomials<false,false,false,true>(vp,coefficients,tags,output,32,workspace);
        return;
      }
    auto& products=workspace->products;
    products[0]=F::set_zero();products[0].raw()[0]=1;
    for(size_t bit=0;bit<Eta;++bit)
      products[CacheStriped?striped_cache_position[bit+1]:bit+1]=tags[bit];
    constexpr const auto& plan=cache_run_plans[CacheStriped?1:0];
    generate_cache_runs<CacheStriped>(vp,products.data(),std::make_index_sequence<plan.count>{});
    if constexpr(CacheStriped) {
      static_assert(Eta==11&&bytes==24&&!PointOnly&&!DegreeOrdered&&!DenseOrdered);
      const auto* c=static_cast<const uint8_t*>(coefficients);
      for(size_t degree=1;degree<=E::degree;++degree) {
        const size_t begin=E::degree_rank_schedule.offsets[degree];
        const size_t end=E::degree_rank_schedule.offsets[degree+1];
        output[E::degree-degree]=F::set_zero();
        for(size_t lane=0;lane<3;++lane) {
          const size_t count=(end-begin-lane+2)/3;
          vp->flambda_dot_product_acc(output[E::degree-degree].raw(),
              c+(begin+lane)*32,96,products.data()+striped_cache_position[begin+lane],count);
        }
      }
      return;
    }
    const auto weighted=[&]<size_t Stride>(const void* ordered) {
      const auto* c=static_cast<const uint8_t*>(ordered);
      if constexpr(PointOnly) {
        output[0]=F::load_dup(c);
        vp->flambda_dot_product_acc(output[0].raw(),c+Stride,Stride,
            products.data()+1,E::monomial_count-1);
      } else for(size_t degree=1;degree<=E::degree;++degree) {
        const size_t begin=E::degree_rank_schedule.offsets[degree];
        const size_t end=E::degree_rank_schedule.offsets[degree+1];
        if constexpr(Stride==bytes)
          vp->flambda_dot_product(output[E::degree-degree].raw(),c+begin*Stride,
              products.data()+begin,end-begin);
        else {
          output[E::degree-degree]=F::set_zero();
          vp->flambda_dot_product_acc(output[E::degree-degree].raw(),c+begin*Stride,Stride,
              products.data()+begin,end-begin);
        }
      }
    };
    constexpr bool already_ordered=DegreeOrdered||Eta!=12;
    if constexpr(Eta!=12)static_assert([] {
      for(size_t pos=0;pos<E::monomial_count;++pos)
        if(E::degree_rank_schedule.ranks[pos]!=pos)return false;
      return true;
    }());
    if constexpr(already_ordered)if(coefficient_stride==bytes) {
      weighted.template operator()<bytes>(coefficients);return;
    }
    if constexpr(Eta==10&&already_ordered)if(coefficient_stride==64) {
      weighted.template operator()<64>(coefficients);return;
    }
    auto& ordered=workspace->ordered;
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(already_ordered&&bytes==24)if(coefficient_stride==32&&vp->bitvec_xor_to==bitvec_xor_to_avx2) {
      new_modeling_convert192_stride_avx2(ordered.data(),24,coefficients,32,E::monomial_count);
      weighted.template operator()<bytes>(ordered.data());return;
    }
#endif
    const auto* c=static_cast<const uint8_t*>(coefficients);
    for(size_t pos=0;pos<E::monomial_count;++pos) {
      size_t source=already_ordered?pos:E::degree_rank_schedule.ranks[pos];
      if constexpr(DenseOrdered)source=dense_layout.position[E::degree_rank_schedule.ranks[pos]];
      ordered[pos]=F::load_dup(c+source*coefficient_stride);
    }
    weighted.template operator()<bytes>(ordered.data());
  }

  static void prove(const vole_parameters* vp, void* out, const void* inputs, const void* h,
                    const void* weights, void* scratch) {
    F::backend = vp;
    auto* anf = static_cast<F*>(scratch);
    coefficients(anf, h, weights);
    prove_coefficients(vp,out,inputs,anf);
  }

  template<bool DegreeOrdered=false,bool DenseOrdered=false,bool TaylorPrepared=false>
  static void prove_coefficients(const vole_parameters* vp,void* out,const void* inputs,F* anf,
      size_t coefficient_stride=bytes,monomial_workspace* workspace=nullptr) {
    NEW_MODELING_PROFILE_START(taylor_timer);
    ephemeral_array<F, Eta> tags;
    alignas(32) ephemeral_array<native_storage<32>,bytes==24?E::monomial_count:1> wide;
    void* taylor_fields=anf;
    const uint16_t* taylor_sources=byte_zeta<bytes==24?32:sizeof(F)>.sources.data();
    const uint16_t* taylor_destinations=byte_zeta<bytes==24?32:sizeof(F)>.destinations.data();
    if constexpr(DegreeOrdered) {
      static_assert(Eta==12&&bytes==24);
      taylor_sources=degree_ordered_zeta32.sources.data();
      taylor_destinations=degree_ordered_zeta32.destinations.data();
    }
    if constexpr(DenseOrdered) {
      taylor_sources=dense_zeta32.sources.data();taylor_destinations=dense_zeta32.destinations.data();
    }
    if constexpr(bytes==32)if(coefficient_stride==64) {
      taylor_sources=byte_zeta<64>.sources.data();
      taylor_destinations=byte_zeta<64>.destinations.data();
    }
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(bytes==24) {
      if(vp->bitvec_xor_to==bitvec_xor_to_avx2&&coefficient_stride!=32) {
        new_modeling_convert192_stride_avx2(wide.data(),32,anf,24,E::monomial_count);
        taylor_fields=wide.data();
      }
    }
#endif
    const auto* in = static_cast<const uint8_t*>(inputs);
    bool dense_taylor_done=TaylorPrepared;
    if constexpr(TaylorPrepared) {
      static_assert(Eta==10);
      for(size_t bit=0;bit<Eta;++bit)tags[bit]=F::load_dup(in+(2*bit+1)*bytes);
    }
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(DenseOrdered)if(vp->bitvec_xor_to==bitvec_xor_to_avx2&&coefficient_stride==32) {
      ephemeral_array<uint64_t,Eta> masks;
      for(size_t bit=0;bit<Eta;++bit) {
        tags[bit]=F::load_dup(in+(2*bit+1)*bytes);
        masks[bit]=vp->ct.mask_eq(in[2*bit*bytes]&1u,1);
      }
      for(size_t group=0;group<4;++group) {
        const auto& plan=dense_taylor3_plans[group];
        new_modeling_taylor_tail3_32_avx2(taylor_fields,plan.full.data(),1,
            plan.quadratic.data(),9,plan.linear.data(),36,masks.data()+3*group);
      }
      dense_taylor_done=true;
    }
#endif
    if(!dense_taylor_done)for (size_t bit = 0; bit < Eta; ++bit) {
      const uint8_t value = in[2 * bit * bytes] & 1u;
      tags[bit] = F::load_dup(in + (2 * bit + 1) * bytes);
      const uint64_t mask=vp->ct.mask_eq(value,1);
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
      if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
        const auto first=E::zeta_schedule.offsets[bit];
        new_modeling_xor_masked_offsets_avx2(taylor_fields,bytes==24?32:sizeof(F),
            taylor_sources+first,taylor_destinations+first,
            E::zeta_schedule.offsets[bit+1]-first,mask);
        continue;
      }
#endif
      F binary=F::set_zero();
      binary.raw()[0]=value;
      for(size_t i=runs.offsets[bit];i<runs.offsets[bit+1];++i) {
        const auto& r=runs.runs[i];
        if constexpr(bytes==sizeof(gf128)) {
          // The native masked byte-vector helper has a bytewise tail below
          // 32 bytes. A single gf128 update uses the native SIMD F2 kernel.
          if(r.count==1) {
            vp->flambda_dot_product_f2_acc(anf[r.source].raw(),
                anf[r.destination].raw(),bytes,binary.raw(),1);
            continue;
          }
        }
        vp->ct.bitvec_xor_to_masked(anf+r.source,r.count*sizeof(F),anf+r.destination,mask);
      }
    }
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(bytes==24) {
      if(taylor_fields!=anf)new_modeling_convert192_stride_avx2(anf,24,wide.data(),32,E::monomial_count);
    }
#endif
    auto* output = static_cast<uint8_t*>(out);
    anf[E::monomial_ranks[0]].store1(output);
    NEW_MODELING_PROFILE_END(taylor_timer, NEW_MODELING_DETAIL_TAYLOR);
    NEW_MODELING_PROFILE_START(monomial_timer);
    ephemeral_array<F, E::degree> layers;
    evaluate_monomials<DegreeOrdered,false,DenseOrdered>(vp,anf,tags.data(),layers.data(),coefficient_stride,workspace);
    // Degree buckets return reverse order; SDitH stores constant term first.
    for (size_t degree = 1; degree <= E::degree; ++degree)
      layers[E::degree - degree].store1(output + degree * bytes);
    NEW_MODELING_PROFILE_END(monomial_timer, NEW_MODELING_DETAIL_MONOMIAL_DOT);
  }

  static void verify(const vole_parameters* vp, void* out, const void* inputs, const void* h,
                     const void* weights, void* scratch) {
    F::backend = vp;
    auto* anf = static_cast<F*>(scratch);
    coefficients(anf, h, weights);
    verify_coefficients(vp,out,inputs,anf);
  }

  // Contract one degree-sized group of representative variables at once.
  // This changes only the verifier's mathematical evaluation order; the prover
  // still constructs the complete model monomial cache above.
  static constexpr size_t verifier_group_width=E::degree;
  static constexpr size_t verifier_group_terms=(size_t{1}<<verifier_group_width)-1;
  struct triple_row { uint16_t destination,begin; uint8_t count; };
  struct triple_group { uint16_t first,end; uint8_t lo,width; };
  struct triple_plan_t {
    std::array<triple_group,(Eta+verifier_group_width-1)/verifier_group_width> groups{};
    std::array<triple_row,E::monomial_count-1> rows{};
    std::array<uint16_t,E::monomial_count-1> sources{};
    size_t row_count=0,term_count=0;
    bool valid=true;
  };
  inline static constexpr auto triple_masks=[] {
    std::array<uint8_t,verifier_group_terms> out{};size_t pos=0;
    for(size_t degree=1;degree<=verifier_group_width;++degree)
      for(size_t mask=1;mask<=verifier_group_terms;++mask)
        if(size_t(std::popcount(mask))==degree)out[pos++]=uint8_t(mask);
    return out;
  }();
  inline static constexpr auto verifier_layout=[] {
    dense_layout_t out{};out.position.fill(UINT16_MAX);out.position[0]=0;
    size_t next=1,lo=0,width=Eta%verifier_group_width;
    if(!width)width=verifier_group_width;
    while(lo<Eta) {
      for(const auto base:E::monomials) {
        if((base>>lo)||size_t(std::popcount(base))>=E::degree)continue;
        out.valid&=out.position[E::monomial_ranks[base]]!=UINT16_MAX;
        for(const auto local:triple_masks) {
          if(local>=(size_t{1}<<width)||size_t(std::popcount(base)+std::popcount(local))>E::degree)continue;
          const size_t rank=E::monomial_ranks[base|(size_t{local}<<lo)];
          out.valid&=rank<E::monomial_count&&out.position[rank]==UINT16_MAX;
          out.position[rank]=uint16_t(next++);
        }
      }
      lo+=width;width=verifier_group_width;
    }
    out.valid&=next==E::monomial_count;return out;
  }();
  static_assert(verifier_layout.valid);
  template<size_t Stride,unsigned Order> inline static constexpr auto triple_plan=[] {
    triple_plan_t out{};size_t group=0;
    constexpr size_t unit=Stride?Stride:1;
    static_assert((E::monomial_count-1)*unit<=UINT16_MAX);
    const auto address=[](size_t rank) {
      const size_t pos=Order==3?verifier_layout.position[rank]:(Order==2?dense_layout.position[rank]:(Order==1?degree_position[rank]:rank));
      return uint16_t(pos*unit);
    };
    for(size_t hi=Eta;hi;) {
      const size_t lo=hi>=verifier_group_width?hi-verifier_group_width:0,width=hi-lo;
      auto& g=out.groups[group++];g.lo=uint8_t(lo);g.width=uint8_t(width);
      g.first=uint16_t(out.row_count);
      for(const auto base:E::monomials) {
        const size_t degree=std::popcount(base);
        if((base>>lo)||degree>=E::degree)continue;
        const size_t rank=E::monomial_ranks[base];
        auto& row=out.rows[out.row_count++];
        row.destination=address(rank);row.begin=uint16_t(out.term_count);
        for(const auto local:triple_masks) {
          if(local>=(size_t{1}<<width)||degree+std::popcount(local)>E::degree)continue;
          const size_t source=base|(size_t{local}<<lo);
          const size_t source_rank=E::monomial_ranks[source];
          out.valid&=source_rank<E::monomial_count;
          out.sources[out.term_count++]=address(source_rank);++row.count;
        }
        out.valid&=row.count>0&&(width==1?row.count==1:row.count>=2);
        if constexpr(Order==3)for(size_t j=1;j<row.count;++j)
          out.valid&=out.sources[row.begin+j]==out.sources[row.begin]+j*unit;
      }
      g.end=uint16_t(out.row_count);hi=lo;
    }
    out.valid&=out.term_count==E::monomial_count-1&&group==out.groups.size();
    return out;
  }();
  template<bool DegreeOrdered=false,bool DenseOrdered=false,bool SiblingOrdered=false>
  static void verify_coefficients(const vole_parameters* vp,void* out,const void* inputs,F* anf,
      size_t coefficient_stride=bytes) {
    NEW_MODELING_PROFILE_START(horner_timer);
    {
      alignas(32) ephemeral_array<F,Eta> variables;
      alignas(32) ephemeral_array<F,verifier_group_terms> weights;
      alignas(32) ephemeral_array<F,SiblingOrdered?1:verifier_group_terms> coefficients;
      alignas(32) ephemeral_array<F,1> product;
      const auto* in=static_cast<const uint8_t*>(inputs);
      for(size_t bit=0;bit<Eta;++bit)variables[bit]=F::load_dup(in+bit*bytes);
      auto* c=reinterpret_cast<uint8_t*>(anf);
      constexpr unsigned order=SiblingOrdered?3:(DenseOrdered?2:(DegreeOrdered?1:0));
      const auto evaluate=[&]<size_t Stride>() {
        constexpr const auto& plan=triple_plan<Stride,order>;
        static_assert(plan.valid);
        const auto ptr=[&](uint16_t offset) {
          if constexpr(Stride)return c+offset;
          else return c+offset*coefficient_stride;
        };
        for(const auto& group:plan.groups) {
          std::array<uint8_t,verifier_group_terms+1> slots{};size_t pos=0;
          for(const auto local:triple_masks) {
            if(local>=(size_t{1}<<group.width))continue;
            const size_t bit=std::countr_zero(local),parent=local&(local-1);
            if(!parent)weights[pos]=variables[group.lo+bit];
            else vp->flambda_product(weights[pos].raw(),weights[slots[parent]].raw(),
                variables[group.lo+bit].raw());
            slots[local]=uint8_t(pos++);
          }
          for(size_t i=group.first;i<group.end;++i) {
            const auto& row=plan.rows[i];
            auto* destination=ptr(row.destination);
            if constexpr(SiblingOrdered) {
              vp->flambda_dot_product_acc(destination,ptr(plan.sources[row.begin]),
                  Stride?Stride:coefficient_stride,weights.data(),row.count);
            } else {
            for(size_t j=0;j<row.count;++j)
              coefficients[j]=F::load_dup(ptr(plan.sources[row.begin+j]));
            if(group.width==1) {
              vp->flambda_product(product[0].raw(),weights[0].raw(),coefficients[0].raw());
              vp->flambda_sum(destination,destination,product[0].raw());
            } else vp->flambda_dot_product_acc(destination,coefficients.data(),sizeof(F),
                weights.data(),row.count);
            }
          }
        }
      };
      if(coefficient_stride==bytes)evaluate.template operator()<bytes>();
      else if(coefficient_stride==32)evaluate.template operator()<32>();
      else if(coefficient_stride==64)evaluate.template operator()<64>();
      else evaluate.template operator()<0>();
      F::load_dup(c).store1(out);
    }
    NEW_MODELING_PROFILE_END(horner_timer,NEW_MODELING_DETAIL_HORNER);
  }

  static constexpr size_t batch=Eta==10?4:(Eta==11?8:2);
  struct packed_fields {
    std::array<F,batch> lanes;
    static packed_fields set_zero() { return {}; }
    packed_fields& operator+=(const packed_fields& rhs) {
      F::backend->bitvec_xor_to(sizeof(lanes),lanes.data(),rhs.lanes.data());
      return *this;
    }
  };
  static_assert(sizeof(packed_fields)==batch*sizeof(F));

  template<bool VerifierOrdered=false>
  static void reconstruct_packed(const vole_parameters* vp,
      const uint8_t* h,size_t first,size_t active,packed_fields* packed,const uint8_t* gamma=nullptr,
      const uint64_t* taylor_masks=nullptr) {
    NEW_MODELING_PROFILE_START(reconstruction_timer);
    static_assert(!VerifierOrdered||Eta==10);
    if constexpr(Eta!=12) {
    static constexpr auto primary=[] {
      auto out=E::split_scatter.primary_dest;
      if constexpr(VerifierOrdered)for(auto& rank:out)rank=verifier_layout.position[rank];
      return out;
    }();
    static constexpr auto secondary=[] {
      auto out=E::split_scatter.secondary_dest;
      if constexpr(VerifierOrdered)for(auto& rank:out)rank=verifier_layout.position[rank];
      return out;
    }();
    static constexpr auto uncovered=[] {
      auto out=E::template uncovered_ranks<P::mu>;
      if constexpr(VerifierOrdered)for(auto& rank:out)rank=verifier_layout.position[rank];
      return out;
    }();
      static_assert([] {
        std::array<bool,E::monomial_count> assigned{};
        for(const auto rank:E::template uncovered_ranks<P::mu>)assigned[rank]=true;
        for(size_t point=0;point<P::mu;++point)assigned[E::split_scatter.primary_dest[point]]=true;
        for(const bool value:assigned)if(!value)return false;
        return true;
      }(),"Each packed coefficient must be assigned before any previous batch value is used");
      for(const auto rank:uncovered)packed[rank]=packed_fields::set_zero();
      const auto load_point=[&](size_t point,packed_fields& value) {
        for(size_t lane=0;lane<active;++lane)
          value.lanes[lane]=F::load_dup(h+((first+lane)*P::mu+point)*bytes);
        for(size_t lane=active;lane<batch;++lane)value.lanes[lane]=F::set_zero();
      };
      for(size_t point=0;point<P::mu;++point)
        load_point(point,packed[primary[point]]);
      for(const auto point:secondary_points) {
        const auto begin=E::split_scatter.secondary_offsets[point],end=E::split_scatter.secondary_offsets[point+1];
        packed_fields value;load_point(point,value);
        for(size_t j=begin;j<end;++j)packed[secondary[j]]+=value;
      }
      if(gamma) {
        std::array<packed_fields,size_t{1}<<E::membership_count> labels{};
        for(size_t label=1;label<labels.size();++label) {
          const size_t bit=std::countr_zero(label);
          for(size_t lane=0;lane<active;++lane)
            labels[label].lanes[lane]=labels[label&(label-1)].lanes[lane]+
                F::load_dup(gamma+((first+lane)*E::membership_count+bit)*bytes);
        }
        static constexpr auto seed=[] {
          auto out=E::membership_seeds();
          if constexpr(VerifierOrdered)for(auto& rank:out.ranks)rank=verifier_layout.position[rank];
          return out;
        }();
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
        if(vp->bitvec_xor_to==bitvec_xor_to_avx2&&sizeof(packed_fields)==64)
          new_modeling_xor_label_groups_avx2(packed,64,labels.data(),seed.ranks.data(),
              seed.offsets.data(),labels.size());
        else
#endif
        for(size_t label=1;label<labels.size();++label)
          for(size_t i=seed.offsets[label];i<seed.offsets[label+1];++i)
            packed[seed.ranks[i]]+=labels[label];
      }
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
      if constexpr(Eta==10)if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
        static_assert(sizeof(packed_fields)==64&&E::monomial_count==386);
        if constexpr(VerifierOrdered)new_modeling_l1_verify_zeta64_constant_avx2(packed);
        else {
          if(taylor_masks)new_modeling_l1_zeta_taylor64_constant_avx2(packed,taylor_masks);
          else new_modeling_l1_zeta64_constant_avx2(packed);
        }
        NEW_MODELING_PROFILE_END(reconstruction_timer,NEW_MODELING_DETAIL_RECONSTRUCTION);
        return;
      }
#endif
      for(size_t bit=0;bit<Eta;++bit) {
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
        if constexpr(sizeof(packed_fields)==64) if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
          const auto pos=E::zeta_schedule.offsets[bit];
          new_modeling_xor_offsets_fields_avx2(packed,sizeof(packed_fields),
              byte_zeta<sizeof(packed_fields)>.destinations.data()+pos,
              byte_zeta<sizeof(packed_fields)>.sources.data()+pos,
              E::zeta_schedule.offsets[bit+1]-pos);
          continue;
        }
#endif
        for(size_t i=runs.offsets[bit];i<runs.offsets[bit+1];++i) {
          const auto& r=runs.runs[i];
          vp->bitvec_xor_to(r.count*sizeof(packed_fields),packed+r.destination,packed+r.source);
        }
      }
      NEW_MODELING_PROFILE_END(reconstruction_timer,NEW_MODELING_DETAIL_RECONSTRUCTION);
      return;
    }
    std::array<packed_fields,P::mu+E::membership_count> values;
    for(size_t point=0;point<P::mu;++point)
      for(size_t lane=0;lane<batch;++lane)
        values[point].lanes[lane]=lane<active?F::load_dup(h+((first+lane)*P::mu+point)*bytes):F::set_zero();
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(Eta==12&&bytes==32) {
      if(gamma&&vp->bitvec_xor_to==bitvec_xor_to_avx2) {
        for(size_t bit=0;bit<E::membership_count;++bit)
          for(size_t lane=0;lane<batch;++lane)
            values[P::mu+bit].lanes[lane]=lane<active?
                F::load_dup(gamma+((first+lane)*E::membership_count+bit)*bytes):F::set_zero();
        static_assert(P::mu+E::membership_count==299&&E::monomial_count==299&&sizeof(packed_fields)==64);
        new_modeling_l5_m4rm6_constant_avx2(packed,values.data());
        NEW_MODELING_PROFILE_END(reconstruction_timer,NEW_MODELING_DETAIL_RECONSTRUCTION);
        return;
      }
    }
    if(vp->bitvec_xor_to==bitvec_xor_to_avx2) reconstruct_avx2(vp,values.data(),packed);
    else reconstruct(vp,values.data(),packed);
#else
    reconstruct(vp,values.data(),packed);
#endif
    NEW_MODELING_PROFILE_END(reconstruction_timer,NEW_MODELING_DETAIL_RECONSTRUCTION);
  }

  static void unpack_lane(F* coefficients,const packed_fields* packed,size_t lane) {
    NEW_MODELING_PROFILE_START(reconstruction_timer);
    for(size_t rank=0;rank<E::monomial_count;++rank)
      coefficients[rank]=packed[rank].lanes[lane];
    NEW_MODELING_PROFILE_END(reconstruction_timer,NEW_MODELING_DETAIL_RECONSTRUCTION);
  }

  static void reconstruct_blocks(const vole_parameters* vp,F* block_coefficients,
      const uint8_t* h,size_t first,size_t active,packed_fields* packed) {
    reconstruct_packed(vp,h,first,active,packed);
    for(size_t lane=0;lane<active;++lane)
      unpack_lane(block_coefficients+lane*E::monomial_count,packed,lane);
  }

#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
  struct linear_pair_plan {
    std::array<uint16_t,4*46> full{};
    std::array<uint16_t,3*84> triangle{};
    bool valid=true;
  };
  inline static constexpr auto linear_pairs=[] {
    std::array<linear_pair_plan,Eta/2> plans{};
    if constexpr(Eta==11)for(size_t pair=0;pair<Eta/2;++pair) {
      auto& plan=plans[pair];size_t nf=0,nt=0;
      const size_t a=size_t{1}<<(2*pair),b=a<<1;
      std::array<bool,E::monomial_count> used{};
      for(size_t rank=0;rank<E::monomial_count;++rank) {
        const size_t base=E::monomials[rank];
        if((base&(a|b))||std::popcount(base)>=4)continue;
        const uint16_t r0=uint16_t(rank),r1=E::monomial_ranks[base|a],r2=E::monomial_ranks[base|b];
        if(std::popcount(base)<=2) {
          const uint16_t r3=E::monomial_ranks[base|a|b];
          for(auto r:{r0,r1,r2,r3}) {plan.valid&=r<E::monomial_count&&!used[r];used[r]=true;}
          plan.full[4*nf]=uint16_t(r0*32);plan.full[4*nf+1]=uint16_t(r1*32);
          plan.full[4*nf+2]=uint16_t(r2*32);plan.full[4*nf+3]=uint16_t(r3*32);++nf;
        } else {
          for(auto r:{r0,r1,r2}) {plan.valid&=r<E::monomial_count&&!used[r];used[r]=true;}
          plan.triangle[3*nt]=uint16_t(r0*32);plan.triangle[3*nt+1]=uint16_t(r1*32);
          plan.triangle[3*nt+2]=uint16_t(r2*32);++nt;
        }
      }
      plan.valid&=nf==46&&nt==84;
      for(size_t bit=0;bit<2;++bit) {
        std::array<uint16_t,E::monomial_count> expected{},actual{};
        expected.fill(UINT16_MAX);actual.fill(UINT16_MAX);
        const size_t v=2*pair+bit;
        for(size_t i=E::zeta_schedule.offsets[v];i<E::zeta_schedule.offsets[v+1];++i)
          expected[E::zeta_schedule.sources[i]]=E::zeta_schedule.destinations[i];
        const auto edge=[&](uint16_t source,uint16_t dest) {
          source/=32;dest/=32;plan.valid&=actual[source]==UINT16_MAX;actual[source]=dest;
        };
        for(size_t i=0;i<nf;++i) {
          const auto* g=plan.full.data()+4*i;
          if(bit==0){edge(g[0],g[1]);edge(g[2],g[3]);}
          else {edge(g[0],g[2]);edge(g[1],g[3]);}
        }
        for(size_t i=0;i<nt;++i) {
          const auto* g=plan.triangle.data()+3*i;edge(g[0],g[bit+1]);
        }
        plan.valid&=expected==actual;
      }
    }
    return plans;
  }();
  static_assert([] {for(const auto& p:linear_pairs)if(!p.valid)return false;return true;}());
  inline static constexpr std::array<uint8_t,11> quadratic_slots={0,1,2,3,4,5,6,8,9,10,12};
  inline static constexpr std::array<uint8_t,5> linear_slots={0,1,2,4,8};
  struct sparse_quad_plan {
    std::array<uint16_t,21*11> quadratic{};
    std::array<uint16_t,35*5> linear{};
    std::array<std::array<uint16_t,25*4>,2> dense_full{};
    std::array<std::array<uint16_t,7*3>,2> dense_triangle{};
    bool valid=true;
  };
  inline static constexpr auto sparse_quads=[] {
    std::array<sparse_quad_plan,2> plans{};
    if constexpr(Eta==11)for(size_t q=0;q<2;++q) {
      auto& plan=plans[q];size_t nq=0,nl=0;
      const size_t shift=4*q,mask=size_t{15}<<shift;
      std::array<bool,E::monomial_count> used{};
      const auto insert=[&](auto& data,size_t index,const auto& slots,size_t base) {
        for(size_t j=0;j<slots.size();++j) {
          const auto rank=E::monomial_ranks[base|(size_t(slots[j])<<shift)];
          plan.valid&=rank<E::monomial_count&&!used[rank];used[rank]=true;
          data[index*slots.size()+j]=uint16_t(rank*32);
        }
      };
      for(size_t rank=0;rank<E::monomial_count;++rank) {
        const size_t base=E::monomials[rank];if(base&mask)continue;
        if(std::popcount(base)==2)insert(plan.quadratic,nq++,quadratic_slots,base);
        if(std::popcount(base)==3)insert(plan.linear,nl++,linear_slots,base);
      }
      plan.valid&=nq==21&&nl==35;
      for(size_t pair=0;pair<2;++pair) {
        const auto& old=linear_pairs[2*q+pair];size_t nf=0,nt=0;
        for(size_t i=0;i<46;++i) {
          const auto* g=old.full.data()+4*i;
          const size_t base=E::monomials[g[0]/32]&~mask;
          if(std::popcount(base)>1)continue;
          for(size_t j=0;j<4;++j) {
            plan.valid&=!used[g[j]/32];plan.dense_full[pair][4*nf+j]=g[j];
          }
          ++nf;
        }
        for(size_t i=0;i<84;++i) {
          const auto* g=old.triangle.data()+3*i;
          const size_t base=E::monomials[g[0]/32]&~mask;
          if(std::popcount(base)>1)continue;
          for(size_t j=0;j<3;++j) {
            plan.valid&=!used[g[j]/32];plan.dense_triangle[pair][3*nt+j]=g[j];
          }
          ++nt;
        }
        plan.valid&=nf==25&&nt==7;
      }
      for(size_t bit=0;bit<4;++bit) {
        std::array<uint16_t,E::monomial_count> expected{},actual{};
        expected.fill(UINT16_MAX);actual.fill(UINT16_MAX);
        const size_t v=shift+bit;
        for(size_t i=E::zeta_schedule.offsets[v];i<E::zeta_schedule.offsets[v+1];++i)
          expected[E::zeta_schedule.sources[i]]=E::zeta_schedule.destinations[i];
        const auto edge=[&](uint16_t source,uint16_t dest) {
          source/=32;dest/=32;plan.valid&=actual[source]==UINT16_MAX;actual[source]=dest;
        };
        const auto sparse_edges=[&](const auto& data,size_t count,const auto& slots) {
          for(size_t i=0;i<count;++i)for(size_t j=0;j<slots.size();++j) {
            const size_t m=slots[j];if(m&(size_t{1}<<bit))continue;
            for(size_t k=0;k<slots.size();++k)if(slots[k]==(m|(size_t{1}<<bit)))
              edge(data[i*slots.size()+j],data[i*slots.size()+k]);
          }
        };
        sparse_edges(plan.quadratic,nq,quadratic_slots);sparse_edges(plan.linear,nl,linear_slots);
        const auto& df=plan.dense_full[bit/2];const auto& dt=plan.dense_triangle[bit/2];
        for(size_t i=0;i<25;++i) {
          const auto* g=df.data()+4*i;
          if((bit&1)==0){edge(g[0],g[1]);edge(g[2],g[3]);}
          else {edge(g[0],g[2]);edge(g[1],g[3]);}
        }
        for(size_t i=0;i<7;++i) {
          const auto* g=dt.data()+3*i;edge(g[0],g[(bit&1)+1]);
        }
        plan.valid&=expected==actual;
      }
    }
    return plans;
  }();
  static_assert([] {for(const auto& q:sparse_quads)if(!q.valid)return false;return true;}());
  static void zeta_quad32(void* fields,const sparse_quad_plan& plan) {
    for(size_t pair=0;pair<2;++pair)
      new_modeling_zeta_pair32_avx2(fields,plan.dense_full[pair].data(),25,plan.dense_triangle[pair].data(),7);
    new_modeling_zeta_sparse4_32_avx2(fields,plan.quadratic.data(),21,plan.linear.data(),35);
  }
  static void taylor_quad32(void* fields,const sparse_quad_plan& plan,const uint64_t* masks) {
    for(size_t pair=0;pair<2;++pair)
      new_modeling_taylor_pair32_avx2(fields,plan.dense_full[pair].data(),25,plan.dense_triangle[pair].data(),7,
          masks[2*pair],masks[2*pair+1]);
    new_modeling_taylor_sparse4_32_avx2(fields,plan.quadratic.data(),21,plan.linear.data(),35,masks);
  }
  static bool sparse_quad_certificate(const vole_parameters* vp) {
    if constexpr(Eta==11)if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
      for(size_t q=0;q<2;++q)for(size_t basis=0;basis<E::monomial_count;++basis)
        for(size_t mode=0;mode<17;++mode) {
          std::array<uint8_t,E::monomial_count> ref{};ref[basis]=1;
          alignas(32) std::array<uint8_t,E::monomial_count*32> actual{};actual[basis*32]=1;
          std::array<uint64_t,4> masks{};
          for(size_t local=0;local<4;++local) {
            const size_t bit=4*q+local;
            masks[local]=uint64_t{0}-(((mode?mode-1:0)>>local)&1u);
            for(size_t i=E::zeta_schedule.offsets[bit];i<E::zeta_schedule.offsets[bit+1];++i) {
              const auto source=E::zeta_schedule.sources[i],dest=E::zeta_schedule.destinations[i];
              if(mode==0)ref[dest]^=ref[source];
              else ref[source]^=ref[dest]*(((mode-1)>>local)&1u);
            }
          }
          if(mode==0)zeta_quad32(actual.data(),sparse_quads[q]);
          else taylor_quad32(actual.data(),sparse_quads[q],masks.data());
          for(size_t rank=0;rank<E::monomial_count;++rank) {
            if(actual[rank*32]!=ref[rank])return false;
            for(size_t byte=1;byte<32;++byte)if(actual[rank*32+byte])return false;
          }
        }
    }
    return true;
  }
  inline static constexpr std::array<uint8_t,8> tail_full_slots={0,1,2,3,4,5,6,7};
  inline static constexpr std::array<uint8_t,7> tail_quadratic_slots={0,1,2,3,4,5,6};
  inline static constexpr std::array<uint8_t,4> tail_linear_slots={0,1,2,4};
  struct tail3_linear_plan {
    std::array<uint16_t,9*8> full{};
    std::array<uint16_t,28*7> quadratic{};
    std::array<uint16_t,56*4> linear{};
    bool valid=true;
  };
  inline static constexpr auto tail3_plan=[] {
    tail3_linear_plan plan{};
    if constexpr(Eta==11) {
      size_t nf=0,nq=0,nl=0;std::array<bool,E::monomial_count> used{};
      const auto insert=[&](auto& data,size_t index,const auto& slots,size_t base) {
        for(size_t j=0;j<slots.size();++j) {
          const auto rank=E::monomial_ranks[base|(size_t(slots[j])<<8)];
          plan.valid&=rank<E::monomial_count&&!used[rank];used[rank]=true;
          data[index*slots.size()+j]=uint16_t(rank*32);
        }
      };
      for(size_t rank=0;rank<E::monomial_count;++rank) {
        const size_t base=E::monomials[rank];if(base&(size_t{7}<<8))continue;
        const auto degree=std::popcount(base);
        if(degree<=1)insert(plan.full,nf++,tail_full_slots,base);
        if(degree==2)insert(plan.quadratic,nq++,tail_quadratic_slots,base);
        if(degree==3)insert(plan.linear,nl++,tail_linear_slots,base);
      }
      plan.valid&=nf==9&&nq==28&&nl==56;
      for(size_t bit=0;bit<3;++bit) {
        std::array<uint16_t,E::monomial_count> expected{},actual{};
        expected.fill(UINT16_MAX);actual.fill(UINT16_MAX);
        const size_t v=8+bit;
        for(size_t i=E::zeta_schedule.offsets[v];i<E::zeta_schedule.offsets[v+1];++i)
          expected[E::zeta_schedule.sources[i]]=E::zeta_schedule.destinations[i];
        const auto edges=[&](const auto& data,size_t count,const auto& slots) {
          for(size_t i=0;i<count;++i)for(size_t j=0;j<slots.size();++j) {
            const size_t m=slots[j];if(m&(size_t{1}<<bit))continue;
            for(size_t k=0;k<slots.size();++k)if(slots[k]==(m|(size_t{1}<<bit))) {
              const auto source=data[i*slots.size()+j]/32,dest=data[i*slots.size()+k]/32;
              plan.valid&=actual[source]==UINT16_MAX;actual[source]=dest;
            }
          }
        };
        edges(plan.full,nf,tail_full_slots);edges(plan.quadratic,nq,tail_quadratic_slots);
        edges(plan.linear,nl,tail_linear_slots);plan.valid&=actual==expected;
      }
    }
    return plan;
  }();
  static_assert(tail3_plan.valid);
  static void zeta_tail3_32(void* fields) {
    new_modeling_zeta_tail3_32_avx2(fields,tail3_plan.full.data(),9,tail3_plan.quadratic.data(),28,
        tail3_plan.linear.data(),56);
  }
  static void taylor_tail3_32(void* fields,const uint64_t* masks) {
    new_modeling_taylor_tail3_32_avx2(fields,tail3_plan.full.data(),9,tail3_plan.quadratic.data(),28,
        tail3_plan.linear.data(),56,masks);
  }
  static bool tail3_linear_certificate(const vole_parameters* vp) {
    if constexpr(Eta==11)if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
      for(size_t basis=0;basis<E::monomial_count;++basis)for(size_t mode=0;mode<9;++mode) {
        std::array<uint8_t,E::monomial_count> ref{};ref[basis]=1;
        alignas(32) std::array<uint8_t,E::monomial_count*32> actual{};actual[basis*32]=1;
        std::array<uint64_t,3> masks{};
        for(size_t local=0;local<3;++local) {
          const size_t bit=8+local;masks[local]=uint64_t{0}-(((mode?mode-1:0)>>local)&1u);
          for(size_t i=E::zeta_schedule.offsets[bit];i<E::zeta_schedule.offsets[bit+1];++i) {
            const auto source=E::zeta_schedule.sources[i],dest=E::zeta_schedule.destinations[i];
            if(mode==0)ref[dest]^=ref[source];
            else ref[source]^=ref[dest]*(((mode-1)>>local)&1u);
          }
        }
        if(mode==0)zeta_tail3_32(actual.data());else taylor_tail3_32(actual.data(),masks.data());
        for(size_t rank=0;rank<E::monomial_count;++rank) {
          if(actual[rank*32]!=ref[rank])return false;
          for(size_t byte=1;byte<32;++byte)if(actual[rank*32+byte])return false;
        }
      }
    }
    return true;
  }
  static bool linear_pair_certificate(const vole_parameters* vp) {
    if constexpr(Eta==11)if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
      for(size_t pair=0;pair<Eta/2;++pair)for(size_t basis=0;basis<E::monomial_count;++basis) {
        const auto& plan=linear_pairs[pair];
        for(size_t mode=0;mode<5;++mode) {
          std::array<uint8_t,E::monomial_count> ref{};ref[basis]=1;
          alignas(32) std::array<uint8_t,E::monomial_count*32> actual{};actual[basis*32]=1;
          for(size_t local=0;local<2;++local) {
            const size_t bit=2*pair+local;
            for(size_t i=E::zeta_schedule.offsets[bit];i<E::zeta_schedule.offsets[bit+1];++i) {
              const auto source=E::zeta_schedule.sources[i],dest=E::zeta_schedule.destinations[i];
              if(mode==0)ref[dest]^=ref[source];
              else ref[source]^=ref[dest]*(((mode-1)>>local)&1u);
            }
          }
          if(mode==0)new_modeling_zeta_pair32_avx2(actual.data(),plan.full.data(),46,plan.triangle.data(),84);
          else new_modeling_taylor_pair32_avx2(actual.data(),plan.full.data(),46,plan.triangle.data(),84,
              uint64_t{0}-((mode-1)&1u),uint64_t{0}-(((mode-1)>>1)&1u));
          for(size_t rank=0;rank<E::monomial_count;++rank) {
            if(actual[rank*32]!=ref[rank])return false;
            for(size_t byte=1;byte<32;++byte)if(actual[rank*32+byte])return false;
          }
        }
      }
    }
    if constexpr(Eta==11)if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
      const auto first=E::zeta_schedule.offsets[Eta-1];
      const auto last=E::zeta_schedule.offsets[Eta];
      for(size_t basis=0;basis<E::monomial_count;++basis) {
        std::array<uint8_t,E::monomial_count> ref{};ref[basis]=1;
        alignas(32) std::array<uint8_t,E::monomial_count*32> actual{};actual[basis*32]=1;
        for(size_t i=first;i<last;++i)
          ref[E::zeta_schedule.destinations[i]]^=ref[E::zeta_schedule.sources[i]];
        new_modeling_zeta_edges32_avx2(actual.data(),byte_zeta<32>.destinations.data()+first,
            byte_zeta<32>.sources.data()+first,last-first);
        for(size_t rank=0;rank<E::monomial_count;++rank) {
          if(actual[rank*32]!=ref[rank])return false;
          for(size_t byte=1;byte<32;++byte)if(actual[rank*32+byte])return false;
        }
      }
    }
    return true;
  }
  static void coefficients_wide192(void* anf,const uint8_t* h,const uint8_t* gamma,const uint64_t* first_masks=nullptr) {
    static_assert(bytes==24||Eta!=11);
    NEW_MODELING_PROFILE_START(reconstruction_timer);
    std::array<native_storage<32>,E::membership_count> variables;
    std::array<native_storage<32>,size_t{1}<<E::membership_count> labels;
    new_modeling_convert192_stride_avx2(variables.data(),32,gamma,24,E::membership_count);
    new_modeling_subset_sums_avx2(labels.data(),variables.data(),E::membership_count,32);
    const auto& seed=E::membership_seeds();
    new_modeling_reconstruct_wide192_avx2(anf,h,P::mu,E::split_scatter.primary_dest.data(),
        E::split_scatter.secondary_offsets.data(),E::split_scatter.secondary_dest.data(),
        secondary_points.data(),secondary_points.size(),
        E::template uncovered_ranks<P::mu>.data(),E::template uncovered_ranks<P::mu>.size(),
        byte_zeta<32>.destinations.data(),byte_zeta<32>.sources.data(),0,
        labels.data(),seed.ranks.data(),seed.offsets.data(),labels.size());
    if(first_masks)new_modeling_l3_zeta_taylor32_constant_avx2(anf,first_masks);
    else new_modeling_l3_zeta32_constant_avx2(anf);
    NEW_MODELING_PROFILE_END(reconstruction_timer,NEW_MODELING_DETAIL_RECONSTRUCTION);
  }
  static void coefficients_from_primary192(void* anf,const uint8_t* gamma,const uint64_t* first_masks=nullptr) {
    static_assert(Eta==11&&bytes==24);
    NEW_MODELING_PROFILE_START(reconstruction_timer);
    std::array<native_storage<32>,E::membership_count> variables;
    std::array<native_storage<32>,size_t{1}<<E::membership_count> labels;
    new_modeling_convert192_stride_avx2(variables.data(),32,gamma,24,E::membership_count);
    new_modeling_subset_sums_avx2(labels.data(),variables.data(),E::membership_count,32);
    new_modeling_finish_primary192_avx2(anf,E::template uncovered_ranks<P::mu>.data(),
        E::template uncovered_ranks<P::mu>.size(),primary_secondary.sources.data(),
        primary_secondary.boundaries.data(),primary_secondary.destinations.data(),48);
    const auto& seed=E::membership_seeds();
    new_modeling_xor_label_groups_avx2(anf,32,labels.data(),seed.ranks.data(),
        seed.offsets.data(),labels.size());
    if(first_masks)new_modeling_l3_zeta_taylor32_constant_avx2(anf,first_masks);
    else new_modeling_l3_zeta32_constant_avx2(anf);
    NEW_MODELING_PROFILE_END(reconstruction_timer,NEW_MODELING_DETAIL_RECONSTRUCTION);
  }
  // Same dense model interpolation, using the existing native paddedGF192
  // carrier and public M4RM patterns. No field/cipher implementation is added.
  static void dense_coefficients192(const vole_parameters* vp,void* anf,const uint8_t* h,const uint8_t* gamma) {
    static_assert(Eta==12&&bytes==24&&P::mu==288&&E::membership_count==4);
    alignas(32) std::array<native_storage<32>,P::mu> values;
    alignas(32) std::array<native_storage<32>,E::membership_count> variables;
    alignas(32) std::array<native_storage<32>,size_t{1}<<E::membership_count> labels;
    static constexpr auto label_schedule=[] {
      struct plan_t {
        std::array<uint16_t,E::monomial_count> ranks{};
        std::array<uint16_t,(size_t{1}<<E::membership_count)+1> offsets{};
      } out{};
      size_t pos=0;
      for(size_t label=1;label<(size_t{1}<<E::membership_count);++label) {
        out.offsets[label]=uint16_t(pos);
        for(size_t rank=0;rank<E::monomial_count;++rank)
          if(E::membership_coefficients()[rank]==label)out.ranks[pos++]=uint16_t(rank);
      }
      out.offsets.back()=uint16_t(pos);return out;
    }();
    NEW_MODELING_PROFILE_START(reconstruction_timer);
    new_modeling_convert192_stride_avx2(values.data(),32,h,24,P::mu);
    new_modeling_m4rm6_indexed_avx2(anf,values.data(),
        reinterpret_cast<const uint8_t*>(dense_patterns().data()),P::mu,E::monomial_count,32);
    NEW_MODELING_PROFILE_END(reconstruction_timer,NEW_MODELING_DETAIL_RECONSTRUCTION);
    NEW_MODELING_PROFILE_START(membership_timer);
    new_modeling_convert192_stride_avx2(variables.data(),32,gamma,24,E::membership_count);
    new_modeling_subset_sums_avx2(labels.data(),variables.data(),E::membership_count,32);
    new_modeling_xor_label_groups_avx2(anf,32,labels.data(),label_schedule.ranks.data(),
        label_schedule.offsets.data(),labels.size());
    NEW_MODELING_PROFILE_END(membership_timer,NEW_MODELING_DETAIL_MEMBERSHIP);
  }
  template<bool Prover> static void relation_dense192(const vole_parameters* vp,void* accumulator,
      const uint8_t* in,const uint8_t* h,const uint8_t* gamma,void* scratch) {
    auto* blocks=fold_relation_storage(scratch);
    relation_monomial_workspace<Prover> monomials;
    alignas(32) ephemeral_array<uint8_t,(E::degree+1)*bytes> output;
    constexpr size_t input_stride=(Prover?2:1)*Eta*bytes;
    static_assert(batch==2&&(batch+1)*sizeof(F)>=batch*32&&E::monomial_count==299);
    for(size_t first=0;first<P::w;first+=batch) {
      const size_t active=std::min(batch,P::w-first);
      NEW_MODELING_PROFILE_START(reconstruction_timer);
      new_modeling_d3_288_m4rm6_stream_avx2(blocks,h+first*P::mu*bytes,
          gamma+first*E::membership_count*bytes,active);
      NEW_MODELING_PROFILE_END(reconstruction_timer,NEW_MODELING_DETAIL_RECONSTRUCTION);
      for(size_t lane=0;lane<active;++lane) {
        auto* anf=reinterpret_cast<F*>(blocks+lane*E::monomial_count*32);
        const uint8_t* input=in+(first+lane)*input_stride;
        if constexpr(Prover) {
          prove_coefficients<false,true>(vp,output.data(),input,anf,32,&monomials);
          vp->bitvec_xor_to(output.size(),accumulator,output.data());
        } else {
          verify_coefficients<false,true>(vp,output.data(),input,anf,32);
          vp->flambda_sum(accumulator,accumulator,output.data());
        }
      }
    }
  }
  template<bool Prover> static void relation_stream256(const vole_parameters* vp,void* accumulator,
      const uint8_t* in,const uint8_t* h,const uint8_t* gamma,void* scratch) {
    static_assert(Eta==12&&bytes==32&&sizeof(F)==32&&P::mu==295&&
        E::membership_count==4&&E::monomial_count==299&&batch==2);
    auto* blocks=static_cast<F*>(scratch);
    constexpr size_t input_stride=(Prover?2:1)*Eta*bytes;
    relation_monomial_workspace<Prover> monomials;
    alignas(32) ephemeral_array<uint8_t,(E::degree+1)*bytes> output;
    for(size_t first=0;first<P::w;first+=batch) {
      const size_t active=std::min(batch,P::w-first);
      NEW_MODELING_PROFILE_START(reconstruction_timer);
      new_modeling_l5_m4rm6_stream_avx2(blocks,h+first*P::mu*bytes,
          gamma+first*E::membership_count*bytes,active);
      NEW_MODELING_PROFILE_END(reconstruction_timer,NEW_MODELING_DETAIL_RECONSTRUCTION);
      for(size_t lane=0;lane<active;++lane) {
        auto* anf=blocks+lane*E::monomial_count;
        const uint8_t* input=in+(first+lane)*input_stride;
        if constexpr(Prover) {
          prove_coefficients<false,true>(vp,output.data(),input,anf,bytes,&monomials);
          vp->bitvec_xor_to(output.size(),accumulator,output.data());
        } else {
          verify_coefficients<false,true>(vp,output.data(),input,anf,bytes);
          vp->flambda_sum(accumulator,accumulator,output.data());
        }
      }
    }
  }
  template<bool Prover,bool PreScattered=false> static void relation_wide192(const vole_parameters* vp,void* accumulator,
      const uint8_t* in,const uint8_t* h,const uint8_t* gamma,void* scratch) {
    auto* base=static_cast<uint8_t*>(scratch);
    constexpr size_t input_stride=(Prover?2:1)*Eta*bytes;
    relation_monomial_workspace<Prover> monomials;
    alignas(32) ephemeral_array<uint8_t,(E::degree+1)*bytes> output;
    for(size_t block=0;block<P::w;++block) {
      uint8_t* anf=base+(PreScattered?block*E::monomial_count*32:0);
      const uint8_t* input=in+block*input_stride;
      if constexpr(Prover) {
        NEW_MODELING_PROFILE_START(taylor_prepare_timer);
        ephemeral_array<F,Eta> tags;
        ephemeral_array<uint64_t,Eta> masks;
        ephemeral_array<uint64_t,16> expanded_first_masks;
        for(size_t bit=0;bit<Eta;++bit) {
          tags[bit]=F::load_dup(input+(2*bit+1)*bytes);
          masks[bit]=vp->ct.mask_eq(input[2*bit*bytes]&1u,1);
        }
        for(size_t bit=0;bit<4;++bit)for(size_t lane=0;lane<4;++lane)
          expanded_first_masks[4*bit+lane]=masks[bit];
        NEW_MODELING_PROFILE_END(taylor_prepare_timer,NEW_MODELING_DETAIL_TAYLOR);
        if constexpr(PreScattered)
          coefficients_from_primary192(anf,gamma+block*E::membership_count*bytes,expanded_first_masks.data());
        else coefficients_wide192(anf,h+block*P::mu*bytes,gamma+block*E::membership_count*bytes,expanded_first_masks.data());
        NEW_MODELING_PROFILE_START(taylor_timer);
        taylor_quad32(anf,sparse_quads[1],masks.data()+4);
        taylor_tail3_32(anf,masks.data()+8);
        memcpy(output.data(),anf+E::monomial_ranks[0]*32,bytes);
        NEW_MODELING_PROFILE_END(taylor_timer,NEW_MODELING_DETAIL_TAYLOR);
        NEW_MODELING_PROFILE_START(monomial_timer);
        ephemeral_array<F,E::degree> layers;
        evaluate_monomials(vp,anf,tags.data(),layers.data(),32,&monomials);
        for(size_t degree=1;degree<=E::degree;++degree)
          layers[E::degree-degree].store1(output.data()+degree*bytes);
        NEW_MODELING_PROFILE_END(monomial_timer,NEW_MODELING_DETAIL_MONOMIAL_DOT);
        vp->bitvec_xor_to(output.size(),accumulator,output.data());
      } else {
        if constexpr(PreScattered)
          coefficients_from_primary192(anf,gamma+block*E::membership_count*bytes);
        else coefficients_wide192(anf,h+block*P::mu*bytes,gamma+block*E::membership_count*bytes);
        verify_coefficients(vp,output.data(),input,reinterpret_cast<F*>(anf),32);
        vp->flambda_sum(accumulator,accumulator,output.data());
      }
    }
  }
#endif

  template<bool Prover> static void relation_from_folded(const vole_parameters* vp,void* accumulator,
      const void* inputs,const void* weights,void* scratch) {
    static_assert(Eta==11&&bytes==24);
    F::backend=vp;
    uint8_t* storage=fold_relation_storage(scratch);
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if(uses_scattered_fold(vp)) {
      relation_wide192<Prover,true>(vp,accumulator,static_cast<const uint8_t*>(inputs),nullptr,
          static_cast<const uint8_t*>(weights),storage);
      return;
    }
#endif
    constexpr size_t h_bytes=(P::n*bytes+31)&~size_t(31);
    relation<Prover>(vp,accumulator,inputs,storage,weights,storage+h_bytes);
  }

  template <bool Prover> static void relation(const vole_parameters* vp,void* accumulator,
      const void* inputs,const void* folded_h,const void* weights,void* scratch) {
    F::backend=vp;
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(Eta==12&&bytes==24) {
      if(vp->bitvec_xor_to==bitvec_xor_to_avx2&&vp->flambda_dot_product==gf192_flambda_dot_product_pclmul) {
        relation_dense192<Prover>(vp,accumulator,static_cast<const uint8_t*>(inputs),
            static_cast<const uint8_t*>(folded_h),static_cast<const uint8_t*>(weights),scratch);
        return;
      }
    }
    if constexpr(Eta==12&&bytes==32) {
      if(vp->bitvec_xor_to==bitvec_xor_to_avx2&&vp->flambda_dot_product==gf256_flambda_dot_product_pclmul) {
        relation_stream256<Prover>(vp,accumulator,static_cast<const uint8_t*>(inputs),
            static_cast<const uint8_t*>(folded_h),static_cast<const uint8_t*>(weights),scratch);
        return;
      }
    }
    if constexpr(Eta==11) {
      if(vp->bitvec_xor_to==bitvec_xor_to_avx2&&vp->flambda_dot_product==gf192_flambda_dot_product_pclmul) {
        relation_wide192<Prover>(vp,accumulator,static_cast<const uint8_t*>(inputs),
            static_cast<const uint8_t*>(folded_h),static_cast<const uint8_t*>(weights),scratch);
        return;
      }
    }
#endif
    relation_monomial_workspace<Prover> monomials;
    auto* packed=static_cast<packed_fields*>(scratch);
    auto* coeffs=reinterpret_cast<F*>(packed+E::monomial_count);
    const auto* h=static_cast<const uint8_t*>(folded_h);
    const auto* in=static_cast<const uint8_t*>(inputs);
    const auto* gamma=static_cast<const uint8_t*>(weights);
    constexpr size_t input_stride=(Prover?2:1)*Eta*bytes;
    alignas(32) ephemeral_array<uint8_t,(E::degree+1)*bytes> output;
    [[maybe_unused]] bool packed_taylor_used=false;
    bool fuse_memberships=Eta==10;
    bool inplace_packed=false;
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(Eta==10&&!Prover) {
      static_assert(sizeof(packed_fields)==64&&E::monomial_ranks[0]==0);
      inplace_packed=vp->bitvec_xor_to==bitvec_xor_to_avx2&&
          vp->flambda_dot_product==gf128_flambda_dot_product_pclmul;
    }
    if constexpr(Eta==12&&bytes==32) {
      fuse_memberships=vp->bitvec_xor_to==bitvec_xor_to_avx2;
      inplace_packed=fuse_memberships&&vp->flambda_dot_product==gf256_flambda_dot_product_pclmul;
    }
#endif
    for(size_t first=0;first<P::w;first+=batch) {
      const size_t active=std::min(batch,P::w-first);
      using mask_workspace=std::conditional_t<Eta==10&&Prover,
          ephemeral_array<uint64_t,2*Eta*4>,no_monomial_workspace>;
      mask_workspace masks;
      const uint64_t* fused_masks=nullptr;
      [[maybe_unused]] bool packed_taylor=false;
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
      if constexpr(Eta==10&&Prover)if(vp->bitvec_xor_to==bitvec_xor_to_avx2&&
          vp->flambda_dot_product==gf128_flambda_dot_product_pclmul) {
        NEW_MODELING_PROFILE_START(packed_mask_timer);
        masks.fill(0);
        for(size_t bit=0;bit<Eta;++bit)for(size_t lane=0;lane<active;++lane) {
          const auto mask=vp->ct.mask_eq(in[(first+lane)*input_stride+2*bit*bytes]&1u,1);
          const size_t offset=(lane/2)*Eta*4+bit*4+(lane%2)*2;
          masks[offset]=mask;masks[offset+1]=mask;
        }
        fused_masks=masks.data();
        packed_taylor=true;inplace_packed=true;packed_taylor_used=true;
        NEW_MODELING_PROFILE_END(packed_mask_timer,NEW_MODELING_DETAIL_TAYLOR);
      }
#endif
      if constexpr(Eta==10&&!Prover) {
        if(inplace_packed)reconstruct_packed<true>(vp,h,first,active,packed,gamma);
        else reconstruct_packed(vp,h,first,active,packed,fuse_memberships?gamma:nullptr);
      } else reconstruct_packed(vp,h,first,active,packed,fuse_memberships?gamma:nullptr,fused_masks);
      for(size_t lane=0;lane<active;++lane) {
        auto* anf=inplace_packed?&packed[0].lanes[lane]:coeffs;
        if(!inplace_packed)unpack_lane(anf,packed,lane);
        const size_t coefficient_stride=inplace_packed?sizeof(packed_fields):bytes;
        if(!fuse_memberships)add_memberships(anf,gamma+(first+lane)*E::membership_count*bytes);
        if constexpr(Prover) {
          if constexpr(Eta==10) {
            if(packed_taylor)prove_coefficients<false,false,true>(vp,output.data(),in+(first+lane)*input_stride,anf,coefficient_stride,&monomials);
            else prove_coefficients(vp,output.data(),in+(first+lane)*input_stride,anf,coefficient_stride,&monomials);
          } else prove_coefficients(vp,output.data(),in+(first+lane)*input_stride,anf,coefficient_stride,&monomials);
          vp->bitvec_xor_to(output.size(),accumulator,output.data());
        } else {
          if constexpr(Eta==10) {
            if(inplace_packed)verify_coefficients<false,false,true>(vp,output.data(),in+(first+lane)*input_stride,anf,coefficient_stride);
            else verify_coefficients(vp,output.data(),in+(first+lane)*input_stride,anf,coefficient_stride);
          } else verify_coefficients(vp,output.data(),in+(first+lane)*input_stride,anf,coefficient_stride);
          vp->flambda_sum(accumulator,accumulator,output.data());
        }
      }
    }
    // Each batch fully overwrites this call-local workspace. Keep its final
    // secret-data clear inside the constraint call, after the last batch.
    if constexpr(Eta==10&&Prover)if(packed_taylor_used) {
      memset(packed,0,E::monomial_count*sizeof(packed_fields));
      __asm__ volatile(""::"r"(packed):"memory");
    }
  }

  static bool batch_check(const vole_parameters* vp) {
    F::backend=vp;
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(Eta==10)if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
      std::array<uint8_t,batch*P::mu*bytes> bh{};
      std::array<uint8_t,batch*E::membership_count*bytes> bg{};
      std::array<packed_fields,E::monomial_count> reordered;
      std::array<F,E::monomial_count> expected;
      for(size_t basis=0;basis<P::mu+E::membership_count;++basis) {
        bh.fill(0);bg.fill(0);
        for(size_t lane=0;lane<batch;++lane)for(size_t byte=0;byte<bytes;++byte) {
          if(basis<P::mu)bh[(lane*P::mu+basis)*bytes+byte]=uint8_t(3+17*lane+13*byte);
          else bg[(lane*E::membership_count+basis-P::mu)*bytes+byte]=uint8_t(3+17*lane+13*byte);
        }
        reconstruct_packed<true>(vp,bh.data(),0,batch,reordered.data(),bg.data());
        for(size_t lane=0;lane<batch;++lane) {
          reference_coefficients(expected.data(),bh.data()+lane*P::mu*bytes,bg.data()+lane*E::membership_count*bytes);
          for(size_t rank=0;rank<E::monomial_count;++rank)
            if(memcmp(expected[rank].raw(),reordered[verifier_layout.position[rank]].lanes[lane].raw(),bytes))return false;
        }
      }
      printf("PASS L1 verifier layout386 input-bases all4lanes/all16bytes; direct native strided dots\n");
    }
#endif
    std::array<uint8_t,P::n*bytes> h;
    std::array<uint8_t,P::w*E::membership_count*bytes> weights;
    std::array<uint8_t,2*P::w*Eta*bytes> inputs{};
    for(size_t i=0;i<h.size();++i) h[i]=uint8_t(i*17+29);
    for(size_t i=0;i<weights.size();++i) weights[i]=uint8_t(i*31+7);
    for(size_t i=0;i<P::w*Eta;++i) {
      inputs[2*i*bytes]=uint8_t(i&1);
      for(size_t j=0;j<bytes;++j) inputs[(2*i+1)*bytes+j]=uint8_t(i*19+j+1);
    }
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(Eta==11) {
      std::array<native_storage<32>,E::monomial_count> wide;
      std::array<F,E::monomial_count> expected;
      for(size_t block=0;block<P::w;++block) {
        coefficients_wide192(wide.data(),h.data()+block*P::mu*bytes,
            weights.data()+block*E::membership_count*bytes);
        reference_coefficients(expected.data(),h.data()+block*P::mu*bytes,
            weights.data()+block*E::membership_count*bytes);
        for(size_t rank=0;rank<E::monomial_count;++rank)
          if(memcmp(&wide[rank],expected[rank].raw(),bytes))return false;
        for(size_t point=0;point<P::mu;++point) {
          auto* d=reinterpret_cast<uint8_t*>(wide.data())+32*E::split_scatter.primary_dest[point];
          memcpy(d,h.data()+(block*P::mu+point)*bytes,bytes);memset(d+bytes,0,32-bytes);
        }
        coefficients_from_primary192(wide.data(),weights.data()+block*E::membership_count*bytes);
        for(size_t rank=0;rank<E::monomial_count;++rank) {
          const auto* d=reinterpret_cast<const uint8_t*>(&wide[rank]);
          if(memcmp(d,expected[rank].raw(),bytes))return false;
          for(size_t j=bytes;j<32;++j)if(d[j])return false;
        }
      }
    }
#endif
    std::array<packed_fields,E::monomial_count> packed;
    std::array<F,batch*E::monomial_count> blocks;
    std::array<F,E::monomial_count> reference;
    for(size_t first=0;first<P::w;first+=batch) {
      const size_t active=std::min(batch,P::w-first);
      reconstruct_blocks(vp,blocks.data(),h.data(),first,active,packed.data());
      for(size_t lane=0;lane<active;++lane) {
        reference_coefficients(reference.data(),h.data()+(first+lane)*P::mu*bytes,
            weights.data()+(first+lane)*E::membership_count*bytes);
        auto* anf=blocks.data()+lane*E::monomial_count;
        add_memberships(anf,weights.data()+(first+lane)*E::membership_count*bytes);
        for(size_t rank=0;rank<E::monomial_count;++rank)
          if(memcmp(reference[rank].raw(),anf[rank].raw(),bytes)) return false;
      }
    }
    bool fused_check=Eta==10;
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(Eta==12&&bytes==32)fused_check=vp->bitvec_xor_to==bitvec_xor_to_avx2;
#endif
    if(fused_check) {
      for(size_t first=0;first<P::w;first+=batch) {
        const size_t active=std::min(batch,P::w-first);
        reconstruct_packed(vp,h.data(),first,active,packed.data(),weights.data());
        for(size_t lane=0;lane<active;++lane) {
          reference_coefficients(reference.data(),h.data()+(first+lane)*P::mu*bytes,
              weights.data()+(first+lane)*E::membership_count*bytes);
          for(size_t rank=0;rank<E::monomial_count;++rank)
            if(memcmp(reference[rank].raw(),packed[rank].lanes[lane].raw(),bytes))return false;
        }
      }
    }
    std::array<packed_fields,2*E::monomial_count> workspace;
    alignas(32) std::array<uint8_t,(E::degree+1)*bytes> expected{},actual{},block;
    for(size_t i=0;i<P::w;++i) {
      prove(vp,block.data(),inputs.data()+2*i*Eta*bytes,h.data()+i*P::mu*bytes,
          weights.data()+i*E::membership_count*bytes,reference.data());
      vp->bitvec_xor_to(expected.size(),expected.data(),block.data());
    }
    relation<true>(vp,actual.data(),inputs.data(),h.data(),weights.data(),workspace.data());
    if(expected!=actual) return false;
    expected.fill(0);actual.fill(0);
    for(size_t i=0;i<P::w;++i) {
      verify(vp,block.data(),inputs.data()+i*Eta*bytes,h.data()+i*P::mu*bytes,
          weights.data()+i*E::membership_count*bytes,reference.data());
      vp->flambda_sum(expected.data(),expected.data(),block.data());
    }
    relation<false>(vp,actual.data(),inputs.data(),h.data(),weights.data(),workspace.data());
    return !memcmp(expected.data(),actual.data(),bytes);
  }

  static bool folded_relation_check(const vole_parameters* native,const vole_parameters* reference) {
    if constexpr(Eta!=11)return true;
    else {
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
      if(native->flambda_dot_product==gf192_flambda_dot_product_pclmul&&!uses_scattered_fold(native))return false;
#endif
      if(uses_scattered_fold(reference))return false;
      constexpr size_t wide_bytes=P::w*E::monomial_count*32;
      constexpr size_t h_bytes=(P::n*bytes+31)&~size_t(31);
      constexpr size_t old_scratch=((batch+1)*sizeof(F)*E::monomial_count+63)&~size_t(31);
      const auto allocate=[](size_t n) {
        return std::unique_ptr<uint8_t,void(*)(void*)>(
            static_cast<uint8_t*>(std::aligned_alloc(32,(n+31)&~size_t(31))),std::free);
      };
      auto state=allocate(wide_bytes+96),h=allocate(h_bytes),workspace=allocate(old_scratch);
      if(!state||!h||!workspace)return false;
      alignas(32) std::array<uint8_t,bytes> seed{},want_y{},actual_y{};
      alignas(32) std::array<uint8_t,limbs*bytes> challenge{};
      std::array<uint8_t,P::r/8> y{};
      std::array<uint8_t,2*P::w*Eta*bytes> inputs{};
      std::array<uint8_t,P::w*E::membership_count*bytes> weights{};
      for(size_t i=0;i<seed.size();++i)seed[i]=uint8_t(7+3*i);
      for(size_t i=0;i<challenge.size();++i)challenge[i]=uint8_t(11+19*i);
      for(size_t i=0;i<y.size();++i)y[i]=uint8_t(9+13*i);
      for(size_t i=0;i<weights.size();++i)weights[i]=uint8_t(7+31*i);
      for(size_t i=0;i<P::w*Eta;++i) {
        inputs[2*i*bytes]=uint8_t(i&1);
        for(size_t j=0;j<bytes;++j)inputs[(2*i+1)*bytes+j]=uint8_t(1+19*i+j);
      }
      fold(native,h.get(),want_y.data(),challenge.data(),seed.data(),y.data());
      const auto guards=[&] {
        for(size_t i=0;i<32;++i)if(state.get()[i]!=0xa5)return false;
        for(size_t i=wide_bytes+32;i<wide_bytes+96;++i)if(state.get()[i]!=0xa5)return false;
        return true;
      };
      for(const auto* vp:{native,reference}) {
        for(bool prover:{true,false}) {
          memset(state.get(),0xa5,wide_bytes+96);
          // A one-byte offset exercises the maximum alignment padding of 31 bytes.
          fold_for_relation(vp,actual_y.data(),challenge.data(),seed.data(),y.data(),state.get()+1);
          if(memcmp(actual_y.data(),want_y.data(),bytes))return false;
          const auto* storage=fold_relation_storage(state.get()+1);
          if(uses_scattered_fold(vp)) {
            for(size_t i=0;i<P::n;++i) {
              const auto* d=storage+fold_destinations32[i];
              if(memcmp(d,h.get()+i*bytes,bytes))return false;
              for(size_t j=bytes;j<32;++j)if(d[j])return false;
            }
          } else if(memcmp(storage,h.get(),P::n*bytes))return false;
          alignas(32) std::array<uint8_t,(E::degree+1)*bytes> expected{},actual{};
          if(prover) {
            relation<true>(vp,expected.data(),inputs.data(),h.get(),weights.data(),workspace.get());
            relation_from_folded<true>(vp,actual.data(),inputs.data(),weights.data(),state.get()+1);
          } else {
            relation<false>(vp,expected.data(),inputs.data(),h.get(),weights.data(),workspace.get());
            relation_from_folded<false>(vp,actual.data(),inputs.data(),weights.data(),state.get()+1);
          }
          if(memcmp(expected.data(),actual.data(),prover?actual.size():bytes)||!guards())return false;
        }
      }
      printf("PASS folded-relation L3 columns=31900 blocks=58 native/reference/prover/verifier guards\n");
      return true;
    }
  }

#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
  static bool primary_scatter_certificate(const vole_parameters* vp) {
    if constexpr(Eta==11)if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
      alignas(32) std::array<uint8_t,P::mu*bytes> input{};
      alignas(32) std::array<uint8_t,E::monomial_count*32+64> actual,expected;
      std::array<native_storage<32>,size_t{1}<<E::membership_count> labels{};
      const auto& seed=E::membership_seeds();
      for(size_t basis=0;basis<P::mu;++basis) {
        input.fill(0);input[basis*bytes]=1;actual.fill(0xa5);expected.fill(0xa5);
        for(size_t point=0;point<P::mu;++point) {
          auto* d=actual.data()+32+32*E::split_scatter.primary_dest[point];
          memcpy(d,input.data()+point*bytes,bytes);memset(d+bytes,0,32-bytes);
        }
        new_modeling_finish_primary192_avx2(actual.data()+32,E::template uncovered_ranks<P::mu>.data(),
            E::template uncovered_ranks<P::mu>.size(),primary_secondary.sources.data(),
            primary_secondary.boundaries.data(),primary_secondary.destinations.data(),48);
        new_modeling_reconstruct_wide192_avx2(expected.data()+32,input.data(),P::mu,
            E::split_scatter.primary_dest.data(),E::split_scatter.secondary_offsets.data(),
            E::split_scatter.secondary_dest.data(),secondary_points.data(),48,
            E::template uncovered_ranks<P::mu>.data(),E::template uncovered_ranks<P::mu>.size(),
            nullptr,nullptr,0,labels.data(),seed.ranks.data(),seed.offsets.data(),labels.size());
        if(actual!=expected)return false;
        for(size_t i=0;i<32;++i)
          if(actual[i]!=0xa5||actual[actual.size()-1-i]!=0xa5)return false;
      }
      printf("PASS primary-scatter maps=550 all192bits bylinear bit-preserving native map; guards\n");
    }
    return true;
  }
#endif

  static bool matrix_check(const vole_parameters* vp, const vole_parameters* ref) {
    alignas(32) std::array<uint8_t, bytes> seed, secret;
    alignas(32) std::array<uint8_t, limbs * bytes> challenge, actual_y, folded_y;
    std::array<uint8_t, P::r / 8> y;
    for (size_t j=0;j<bytes;++j) { seed[j]=uint8_t(3*j+7); secret[j]=uint8_t(j+5); }
    for (size_t j=0;j<challenge.size();++j) challenge[j]=uint8_t(19*j+11);
    for (size_t j=0;j<y.size();++j) y[j]=uint8_t(13*j+9);
    const size_t size = (P::n * bytes + 31) & ~size_t(31);
    std::unique_ptr<uint8_t, void(*)(void*)> all(
        static_cast<uint8_t*>(std::aligned_alloc(32, size)), std::free);
    if (!all) return false;
    fold(vp, all.get(), folded_y.data(), challenge.data(), seed.data(), y.data());
    matrix_rng_t rng;
    ref->matrix_prg.matrix_rng_init(&rng, seed.data(), P::r);
    constexpr size_t cipher_bytes=P::lambda==128?16:32;
    alignas(32) std::array<uint8_t, ((P::r+8*cipher_bytes-1)/(8*cipher_bytes))*cipher_bytes> column;
    alignas(32) std::array<uint8_t, bytes> expected;
    for (const size_t index : {size_t(0),size_t(1),P::r-1,P::r,P::n-1}) {
      ref->matrix_prg.matrix_rng_get_row(&rng, column.data(), index);
      ref->flambda_dot_product(expected.data(), column.data(), challenge.data(), limbs);
      if (memcmp(expected.data(), all.get()+index*bytes, bytes)) return false;
    }
    std::array<uint8_t, (P::w*Eta+7)/8> witness;
    keygen(vp, actual_y.data(), witness.data(), secret.data(), seed.data());
    std::array<uint8_t, P::r/8> expected_y = {};
    for (size_t i=0;i<P::w;++i) {
      uint16_t point=0;
      for (size_t bit=0;bit<Eta;++bit)
        point |= uint16_t((witness[(i*Eta+bit)/8] >> ((i*Eta+bit)%8)) & 1u) << bit;
      size_t position=P::mu;
      for (size_t j=0;j<P::mu;++j) if (E::points[j]==point) position=j;
      if (position==P::mu) return false;
      ref->matrix_prg.matrix_rng_get_row(&rng, column.data(), i*P::mu+position);
      for (size_t j=0;j<expected_y.size();++j) expected_y[j] ^= column[j];
    }
    return !memcmp(actual_y.data(), expected_y.data(), expected_y.size());
  }

#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
  static bool l1_packed_taylor_certificate(const vole_parameters* vp) {
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(Eta==10)if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
      for(size_t bit=0;bit<Eta;++bit)for(size_t lane=0;lane<4;++lane)
        for(size_t basis=0;basis<E::monomial_count;++basis) {
          alignas(32) std::array<uint8_t,E::monomial_count*64+64> actual{},expected{};
          actual.fill(0xa5);std::fill(actual.begin()+32,actual.end()-32,0);
          for(size_t j=0;j<16;++j)actual[32+basis*64+lane*16+j]=uint8_t(17*j+3*basis+1);
          expected=actual;
          const auto begin=E::zeta_schedule.offsets[bit],end=E::zeta_schedule.offsets[bit+1];
          for(size_t i=begin;i<end;++i)for(size_t j=0;j<16;++j)
            expected[32+E::zeta_schedule.sources[i]*64+lane*16+j]^=
                expected[32+E::zeta_schedule.destinations[i]*64+lane*16+j];
          std::array<uint64_t,4> masks{};masks[lane]=UINT64_MAX;
          new_modeling_l1_taylor64_layer_avx2(actual.data()+32,byte_zeta<64>.destinations.data()+begin,
              byte_zeta<64>.sources.data()+begin,end-begin,masks.data());
          if(actual!=expected)return false;
        }
      printf("PASS L1 packed-Taylor all386 bases/4lanes/10layers/16B/guards\n");
    }
#endif
    return true;
  }
  static bool l3_fixed_zeta_certificate(const vole_parameters* vp) {
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(Eta==11)if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
      for(size_t basis=0;basis<E::monomial_count;++basis) {
        alignas(32) std::array<uint8_t,E::monomial_count*32+64> actual{},expected{};
        actual.fill(0xa5);std::fill(actual.begin()+32,actual.end()-32,0);
        for(size_t byte=0;byte<32;++byte)
          actual[32+basis*32+byte]=uint8_t(1+byte*17+basis*3);
        expected=actual;
        for(size_t bit=0;bit<Eta;++bit)
          for(size_t edge=E::zeta_schedule.offsets[bit];edge<E::zeta_schedule.offsets[bit+1];++edge)
            for(size_t byte=0;byte<32;++byte)
              expected[32+E::zeta_schedule.destinations[edge]*32+byte]^=
                  expected[32+E::zeta_schedule.sources[edge]*32+byte];
        new_modeling_l3_zeta32_constant_avx2(actual.data()+32);
        if(actual!=expected)return false;
      }
      printf("PASS L3 fixedZeta562 bases/all32bytes/guards/all1936edges\n");
    }
#else
    (void)vp;
#endif
    return true;
  }
  static bool l3_fused_zeta_taylor_certificate(const vole_parameters* vp) {
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(Eta==11)if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
      for(unsigned mask=0;mask<16;++mask)for(size_t basis=0;basis<E::monomial_count;++basis) {
        alignas(32) std::array<uint8_t,E::monomial_count*32+64> actual{},expected{};
        actual.fill(0xa5);std::fill(actual.begin()+32,actual.end()-32,0);
        for(size_t byte=0;byte<32;++byte)actual[32+basis*32+byte]=uint8_t(1+byte*17+basis*3);
        expected=actual;
        for(size_t bit=0;bit<Eta;++bit)
          for(size_t edge=E::zeta_schedule.offsets[bit];edge<E::zeta_schedule.offsets[bit+1];++edge)
            for(size_t byte=0;byte<32;++byte)
              expected[32+E::zeta_schedule.destinations[edge]*32+byte]^=
                  expected[32+E::zeta_schedule.sources[edge]*32+byte];
        std::array<uint64_t,16> expanded{};
        for(size_t bit=0;bit<4;++bit) {
          const unsigned value=(mask>>bit)&1u;
          for(size_t lane=0;lane<4;++lane)expanded[4*bit+lane]=uint64_t{0}-value;
          for(size_t edge=E::zeta_schedule.offsets[bit];edge<E::zeta_schedule.offsets[bit+1];++edge)
            for(size_t byte=0;byte<32;++byte)
              expected[32+E::zeta_schedule.sources[edge]*32+byte]^=
                  expected[32+E::zeta_schedule.destinations[edge]*32+byte]*value;
        }
        new_modeling_l3_zeta_taylor32_constant_avx2(actual.data()+32,expanded.data());
        if(actual!=expected)return false;
      }
      printf("PASS L3 fusedZetaTaylor562 bases/all16Amasks/all32bytes/guards/fullUP+firstDOWN\n");
    }
#else
    (void)vp;
#endif
    return true;
  }
  static bool l1_fused_zeta_taylor_certificate(const vole_parameters* vp) {
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(Eta==10)if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
      constexpr std::array<uint16_t,20> modes{
          0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,0x155,0x2aa,0x3ff,0x080};
      for(const auto mode:modes)for(size_t basis=0;basis<E::monomial_count;++basis) {
        alignas(32) std::array<uint8_t,E::monomial_count*64+64> actual{},expected{};
        actual.fill(0xa5);std::fill(actual.begin()+32,actual.end()-32,0);
        for(size_t byte=0;byte<64;++byte)
          actual[32+basis*64+byte]=uint8_t(1+byte*17+basis*3);
        expected=actual;
        for(size_t bit=0;bit<Eta;++bit)
          for(size_t edge=E::zeta_schedule.offsets[bit];edge<E::zeta_schedule.offsets[bit+1];++edge)
            for(size_t byte=0;byte<64;++byte)
              expected[32+E::zeta_schedule.destinations[edge]*64+byte]^=
                  expected[32+E::zeta_schedule.sources[edge]*64+byte];
        std::array<uint64_t,2*Eta*4> masks{};
        for(size_t bit=0;bit<Eta;++bit)for(size_t lane=0;lane<4;++lane) {
          const size_t value=((mode^(lane*0x111))>>bit)&1u;
          const size_t offset=(lane/2)*Eta*4+bit*4+(lane%2)*2;
          masks[offset]=masks[offset+1]=uint64_t{0}-value;
          for(size_t edge=E::zeta_schedule.offsets[bit];edge<E::zeta_schedule.offsets[bit+1];++edge)
            for(size_t byte=0;byte<16;++byte)
              expected[32+E::zeta_schedule.sources[edge]*64+lane*16+byte]^=
                  expected[32+E::zeta_schedule.destinations[edge]*64+lane*16+byte]*value;
        }
        new_modeling_l1_zeta_taylor64_constant_avx2(actual.data()+32,masks.data());
        if(actual!=expected)return false;
      }
      printf("PASS L1 fusedZetaTaylor386 bases/all16Amasks+4mixed/all4lanes/all16bytes/guards\n");
    }
#else
    (void)vp;
#endif
    return true;
  }
  static bool l1_register_taylor_certificate(const vole_parameters* vp) {
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(Eta==10)if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
      constexpr std::array<size_t,3> starts{0,4,8},widths{4,4,2};
      for(size_t group=0;group<3;++group)for(size_t mode=0;mode<(size_t{1}<<widths[group]);++mode)
        for(size_t basis=0;basis<E::monomial_count;++basis) {
          alignas(32) std::array<uint8_t,E::monomial_count*64+64> actual{},expected{};
          actual.fill(0xa5);std::fill(actual.begin()+32,actual.end()-32,0);
          for(size_t lane=0;lane<4;++lane)for(size_t byte=0;byte<16;++byte)
            actual[32+basis*64+lane*16+byte]=uint8_t(1+lane*29+byte*17+basis*3);
          expected=actual;
          std::array<uint64_t,2*Eta*4> masks{};
          for(size_t bit=starts[group];bit<starts[group]+widths[group];++bit)
            for(size_t lane=0;lane<4;++lane) {
              const size_t value=((mode^lane)>>(bit-starts[group]))&1u;
              const size_t offset=(lane/2)*Eta*4+bit*4+(lane%2)*2;
              masks[offset]=masks[offset+1]=uint64_t{0}-value;
              for(size_t edge=E::zeta_schedule.offsets[bit];edge<E::zeta_schedule.offsets[bit+1];++edge)
                for(size_t byte=0;byte<16;++byte)
                  expected[32+E::zeta_schedule.sources[edge]*64+lane*16+byte]^=
                      expected[32+E::zeta_schedule.destinations[edge]*64+lane*16+byte]*value;
            }
          new_modeling_l1_taylor64_constant_avx2(actual.data()+32,masks.data());
          if(actual!=expected)return false;
        }
      printf("PASS L1 registerTaylor386 bases/all16+16+4groupmasks/all4lanes/all16bytes/guards\n");
    }
#else
    (void)vp;
#endif
    return true;
  }

  static bool l1_zeta_certificate(const vole_parameters* vp) {
    if constexpr(Eta!=10)return true;
    else {
      if(vp->bitvec_xor_to!=bitvec_xor_to_avx2)return true;
      constexpr size_t n=E::monomial_count*64;
      alignas(32) std::array<uint8_t,n+64> actual;
      std::array<uint8_t,n> expected;
      for(size_t basis=0;basis<E::monomial_count;++basis) {
        actual.fill(0xa5);expected.fill(0);
        for(size_t byte=0;byte<64;++byte)expected[basis*64+byte]=uint8_t(basis*3+byte*17+1);
        memcpy(actual.data()+32,expected.data(),n);
        for(size_t bit=0;bit<Eta;++bit)
          for(size_t i=E::zeta_schedule.offsets[bit];i<E::zeta_schedule.offsets[bit+1];++i)
            for(size_t byte=0;byte<64;++byte)
              expected[E::zeta_schedule.destinations[i]*64+byte]^=
                  expected[E::zeta_schedule.sources[i]*64+byte];
        new_modeling_l1_zeta64_constant_avx2(actual.data()+32);
        if(memcmp(actual.data()+32,expected.data(),n))return false;
        for(size_t byte=0;byte<32;++byte)
          if(actual[byte]!=0xa5||actual[n+32+byte]!=0xa5)return false;
      }
      printf("PASS L1 Zeta packed64 bases=%zu allbytes/guards\n",E::monomial_count);
      return true;
    }
  }
#endif

  static bool verifier_monomial_certificate(const vole_parameters* vp) {
    if constexpr(bytes!=16&&bytes!=24)return true;
    else {
      F::backend=vp;
      alignas(32) std::array<F,E::monomial_count> coeffs,horner,original;
      alignas(32) std::array<F,Eta> variables;
      alignas(32) std::array<uint8_t,bytes> actual,expected;
      alignas(32) std::array<uint8_t,(Eta==12?E::monomial_count*32:1)> ordered;
      const auto pack_ordered=[&] {
        if constexpr(Eta==12) {
          ordered.fill(0);
          for(size_t rank=0;rank<E::monomial_count;++rank)
            memcpy(ordered.data()+degree_position[rank]*32,coeffs[rank].raw(),bytes);
        }
      };
      for(size_t bit=0;bit<Eta;++bit)
        for(size_t byte=0;byte<bytes;++byte)variables[bit].raw()[byte]=uint8_t(17+31*bit+19*byte);
      /* Original ordinary Horner over each coefficient unit vector. */
      for(size_t basis=0;basis<E::monomial_count;++basis) {
        coeffs.fill(F::set_zero());coeffs[basis].raw()[0]=1;horner=coeffs;
        for(size_t bit=Eta;bit-- >0;)
          for(size_t i=E::horner_schedule.offsets[bit];i<E::horner_schedule.offsets[bit+1];++i)
            vp->flambda_dot_product_acc(horner[E::horner_schedule.destinations[i]].raw(),
                variables[bit].raw(),bytes,horner[E::horner_schedule.sources[i]].raw(),1);
        horner[E::monomial_ranks[0]].store1(expected.data());
        original=coeffs;
        verify_coefficients(vp,actual.data(),variables.data(),coeffs.data());
        coeffs=original;
        if(actual!=expected)return false;
        if constexpr(Eta==12) {
          pack_ordered();
          verify_coefficients<true>(vp,actual.data(),variables.data(),reinterpret_cast<F*>(ordered.data()),32);
          if(actual!=expected)return false;
          pack_ordered();
          // Conjugated fixed Taylor addresses must preserve every coefficient.
          std::array<uint8_t,2*Eta*bytes> input{};
          for(size_t bit=0;bit<Eta;++bit) {
            input[2*bit*bytes]=uint8_t(bit&1);
            variables[bit].store1(input.data()+(2*bit+1)*bytes);
          }
          alignas(32) std::array<uint8_t,(E::degree+1)*bytes> pactual,pexpected;
          horner=coeffs;
          prove_coefficients(vp,pexpected.data(),input.data(),horner.data());
          prove_coefficients<true>(vp,pactual.data(),input.data(),reinterpret_cast<F*>(ordered.data()),32);
          if(pactual!=pexpected)return false;
        }
      }
      /* Complete Boolean domain, checked by independent subset evaluation. */
      for(size_t rank=0;rank<E::monomial_count;++rank)
        for(size_t byte=0;byte<bytes;++byte)coeffs[rank].raw()[byte]=uint8_t(7+rank*23+byte*13);
      for(size_t point=0;point<(size_t{1}<<Eta);++point) {
        expected.fill(0);
        for(size_t bit=0;bit<Eta;++bit) {
          variables[bit]=F::set_zero();variables[bit].raw()[0]=(point>>bit)&1u;
        }
        for(size_t rank=0;rank<E::monomial_count;++rank)
          if((point&E::monomials[rank])==E::monomials[rank])
            for(size_t byte=0;byte<bytes;++byte)expected[byte]^=coeffs[rank].raw()[byte];
        original=coeffs;
        verify_coefficients(vp,actual.data(),variables.data(),coeffs.data());
        coeffs=original;
        if(actual!=expected)return false;
        if constexpr(Eta==12) {
          pack_ordered();
          verify_coefficients<true>(vp,actual.data(),variables.data(),reinterpret_cast<F*>(ordered.data()),32);
          if(actual!=expected)return false;
        }
      }
      printf("PASS verifier-monomial identity coefficient-bases=%zu Boolean-points=%zu\n",
          E::monomial_count,size_t{1}<<Eta);
      if constexpr(Eta==12)
        printf("PASS no-gather ordered coefficients=%zu Taylor-bases=%zu Boolean-points=%zu\n",
            E::monomial_count,E::monomial_count,size_t{1}<<Eta);
      return true;
    }
  }

#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
  static bool dense192_certificate(const vole_parameters* vp) {
    if constexpr(Eta!=12||(bytes!=24&&bytes!=32))return true;
    else {
      if(vp->bitvec_xor_to!=bitvec_xor_to_avx2)return true;
      F::backend=vp;
      std::array<F,E::monomial_count> expected;
      if constexpr(bytes==24) {
      std::array<uint8_t,P::mu*bytes> h{};
      std::array<uint8_t,E::membership_count*bytes> gamma{};
      alignas(32) std::array<uint8_t,E::monomial_count*32+64> actual;
      for(size_t basis=0;basis<P::mu+E::membership_count;++basis) {
        h.fill(0);gamma.fill(0);actual.fill(0xa5);
        if(basis<P::mu)h[basis*bytes]=1;else gamma[(basis-P::mu)*bytes]=1;
        reference_coefficients(expected.data(),h.data(),gamma.data());
        dense_coefficients192(vp,actual.data()+32,h.data(),gamma.data());
        for(size_t rank=0;rank<E::monomial_count;++rank) {
          const auto* value=actual.data()+32+rank*32;
          if(memcmp(value,expected[rank].raw(),bytes))return false;
          for(size_t byte=bytes;byte<32;++byte)if(value[byte])return false;
        }
        for(size_t byte=0;byte<32;++byte)
          if(actual[byte]!=0xa5||actual[actual.size()-32+byte]!=0xa5)return false;
      }
      printf("PASS dense192 public-linear bases=%zu coefficients=%zu padding/guards\n",
          P::mu+E::membership_count,E::monomial_count);
      }
      // The map is F2-linear and the emitted kernel uses only whole-byte XOR,
      // fixed loads/stores and zero extension. These input bases therefore
      // certify all field values. Exercise every byte and both output lanes.
      std::array<uint8_t,2*P::mu*bytes> hs{};
      std::array<uint8_t,2*E::membership_count*bytes> gs{};
      alignas(32) std::array<uint8_t,2*E::monomial_count*32+64> streamed;
      constexpr auto stream=bytes==24?new_modeling_d3_288_m4rm6_stream_avx2:
          new_modeling_l5_m4rm6_stream_avx2;
      streamed.fill(0xa5);
      stream(streamed.data()+32,nullptr,nullptr,0);
      for(auto byte:streamed)if(byte!=0xa5)return false;
      for(size_t active=1;active<=2;++active) {
        constexpr size_t basis_count=P::mu+E::membership_count;
        for(size_t basis=0;basis<active*basis_count;++basis) {
          hs.fill(0);gs.fill(0);streamed.fill(0xa5);
          const size_t lane=basis/basis_count,index=basis%basis_count;
          uint8_t* value=index<P::mu?hs.data()+(lane*P::mu+index)*bytes:
              gs.data()+(lane*E::membership_count+index-P::mu)*bytes;
          for(size_t byte=0;byte<bytes;++byte)value[byte]=uint8_t(17*byte+3*basis+1);
          stream(streamed.data()+32,hs.data(),gs.data(),active);
          for(size_t block=0;block<active;++block) {
            reference_coefficients(expected.data(),hs.data()+block*P::mu*bytes,
                gs.data()+block*E::membership_count*bytes);
            for(size_t rank=0;rank<E::monomial_count;++rank) {
              const size_t coordinate=dense_layout.position[rank];
              const auto* actual=streamed.data()+32+(block*E::monomial_count+coordinate)*32;
              if(memcmp(actual,expected[rank].raw(),bytes))return false;
              for(size_t byte=bytes;byte<32;++byte)if(actual[byte])return false;
            }
          }
          for(size_t byte=0;byte<32;++byte)if(streamed[byte]!=0xa5)return false;
          for(size_t byte=32+active*E::monomial_count*32;byte<streamed.size();++byte)
            if(streamed[byte]!=0xa5)return false;
        }
      }
      printf("PASS dense%zu stream linear bases=%zu+%zu full%zuB padding/guards/zero-active\n",
          bytes*8,P::mu+E::membership_count,2*(P::mu+E::membership_count),bytes);
      return true;
    }
  }
#endif

  static bool dense_taylor3_certificate(const vole_parameters* vp) {
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if constexpr(Eta==12)if(vp->bitvec_xor_to==bitvec_xor_to_avx2) {
      for(size_t group=0;group<4;++group)for(size_t basis=0;basis<E::monomial_count;++basis)
        for(size_t mode=0;mode<8;++mode) {
          std::array<uint8_t,E::monomial_count> ref{};ref[basis]=1;
          alignas(32) std::array<uint8_t,E::monomial_count*32+64> actual{};
          std::fill_n(actual.data(),32,uint8_t{0xa5});
          std::fill_n(actual.data()+32+E::monomial_count*32,32,uint8_t{0xa5});
          const size_t position=dense_layout.position[basis];
          for(size_t byte=0;byte<32;++byte)actual[32+position*32+byte]=uint8_t(byte*7+1);
          std::array<uint64_t,3> masks{};
          for(size_t local=0;local<3;++local) {
            const size_t bit=3*group+local;
            masks[local]=uint64_t{0}-((mode>>local)&1u);
            for(size_t i=E::zeta_schedule.offsets[bit];i<E::zeta_schedule.offsets[bit+1];++i)
              ref[E::zeta_schedule.sources[i]]^=ref[E::zeta_schedule.destinations[i]]*((mode>>local)&1u);
          }
          const auto& plan=dense_taylor3_plans[group];
          new_modeling_taylor_tail3_32_avx2(actual.data()+32,plan.full.data(),1,
              plan.quadratic.data(),9,plan.linear.data(),36,masks.data());
          for(size_t rank=0;rank<E::monomial_count;++rank)for(size_t byte=0;byte<32;++byte)
            if(actual[32+32*dense_layout.position[rank]+byte]!=(ref[rank]?uint8_t(byte*7+1):uint8_t{0}))return false;
          for(size_t byte=0;byte<32;++byte)
            if(actual[byte]!=0xa5||actual[32+E::monomial_count*32+byte]!=0xa5)return false;
        }
      printf("PASS dense%zu Taylor3 full299 bases/all8 masks/all4 groups/32B/guards\n",bytes*8);
    }
#else
    (void)vp;
#endif
    return true;
  }

  static bool dense_layout_certificate(const vole_parameters* vp) {
    if constexpr(Eta!=12)return true;
    else {
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
      if(vp->bitvec_xor_to!=bitvec_xor_to_avx2)return true;
#else
      return true;
#endif
      F::backend=vp;
      alignas(32) std::array<F,E::monomial_count> coefficients,reference;
      alignas(32) std::array<uint8_t,E::monomial_count*32+64> permuted;
      std::array<uint8_t,Eta*bytes> verify_input{};
      std::array<uint8_t,2*Eta*bytes> prove_input{};
      for(size_t bit=0;bit<Eta;++bit) {
        prove_input[2*bit*bytes]=uint8_t(bit&1);
        for(size_t byte=0;byte<bytes;++byte)
          prove_input[(2*bit+1)*bytes+byte]=verify_input[bit*bytes+byte]=uint8_t(11+17*bit+31*byte);
      }
      alignas(32) std::array<uint8_t,(E::degree+1)*bytes> expected,actual;
      for(size_t basis=0;basis<E::monomial_count;++basis) {
        coefficients.fill(F::set_zero());
        for(size_t byte=0;byte<bytes;++byte)coefficients[basis].raw()[byte]=uint8_t(7+basis*13+byte*19);
        const auto pack=[&] {
          permuted.fill(0xa5);memset(permuted.data()+32,0,E::monomial_count*32);
          for(size_t rank=0;rank<E::monomial_count;++rank)
            memcpy(permuted.data()+32+dense_layout.position[rank]*32,coefficients[rank].raw(),bytes);
        };
        pack();reference=coefficients;
        verify_coefficients(vp,expected.data(),verify_input.data(),reference.data());
        verify_coefficients<false,true>(vp,actual.data(),verify_input.data(),
            reinterpret_cast<F*>(permuted.data()+32),32);
        if(memcmp(expected.data(),actual.data(),bytes))return false;
        pack();reference=coefficients;
        prove_coefficients(vp,expected.data(),prove_input.data(),reference.data());
        prove_coefficients<false,true>(vp,actual.data(),prove_input.data(),
            reinterpret_cast<F*>(permuted.data()+32),32);
        if(expected!=actual)return false;
        for(size_t byte=0;byte<32;++byte)
          if(permuted[byte]!=0xa5||permuted[permuted.size()-32+byte]!=0xa5)return false;
      }
      printf("PASS dense%zu layout sign+verify coefficient-bases=299 full%zuB Taylor/guards\n",bytes*8,bytes);
      return true;
    }
  }

  static bool arithmetic_check(const vole_parameters* vp) {
    F::backend = vp;
    vole_parameters reference_backend;
    vole_parameters_init_with_variant_ref(&reference_backend, vp->LAMBDA, vp->TAU, vp->KAPPA, vp->proofow_variant);
    const auto reference_multiply = [&](const F& x, const F& y) {
      F out{};
      reference_backend.flambda_product(out.raw(), x.raw(), y.raw());
      return out;
    };
    // A fixed identity certificate: independent expansion of R(s+v*T), plus
    // R evaluated at s+v*t, compared with the model Taylor/monomial and Horner paths.
    std::array<uint8_t, P::mu * bytes> h;
    std::array<uint8_t, E::membership_count * bytes> weights;
    for (size_t j = 0; j < h.size(); ++j) h[j] = uint8_t(17 * j + 29);
    for (size_t j = 0; j < weights.size(); ++j) weights[j] = uint8_t(31 * j + 7);
    std::array<uint8_t, 2 * Eta * bytes> inputs = {};
    std::array<F, Eta> tags;
    constexpr uint16_t point = E::points[P::mu / 2];
    for (size_t bit = 0; bit < Eta; ++bit) {
      inputs[2 * bit * bytes] = (point >> bit) & 1u;
      for (size_t j = 0; j < bytes; ++j) inputs[(2 * bit + 1) * bytes + j] = uint8_t(bit * 19 + j + 1);
      tags[bit] = F::load_dup(inputs.data() + (2 * bit + 1) * bytes);
    }
    std::array<F, E::monomial_count> original;
    coefficients(original.data(), h.data(), weights.data());
    std::array<F,E::monomial_count> old_coefficients;
    reference_coefficients(old_coefficients.data(),h.data(),weights.data());
    for(size_t rank=0;rank<E::monomial_count;++rank)
      if(memcmp(original[rank].raw(),old_coefficients[rank].raw(),bytes)) {fprintf(stderr,"FAIL coefficient rank %zu\n",rank);return false;}
    std::array<F, E::degree + 1> expected;
    expected.fill(F::set_zero());
    for (size_t rank = 0; rank < E::monomial_count; ++rank) {
      std::array<F, E::degree + 1> term;
      term.fill(F::set_zero());
      term[0] = original[rank];
      size_t degree = 0;
      for (size_t bit = 0; bit < Eta; ++bit) if ((E::monomials[rank] >> bit) & 1u) {
        ++degree;
        for (size_t d = degree; d > 0; --d)
          term[d] = term[d].times_bit((point >> bit) & 1u) + reference_multiply(tags[bit], term[d - 1]);
        term[0] = term[0].times_bit((point >> bit) & 1u);
      }
      for (size_t d = 0; d <= E::degree; ++d) expected[d] += term[d];
    }
    alignas(32) std::array<F, E::monomial_count> scratch;
    alignas(32) std::array<uint8_t, (E::degree + 1) * bytes> actual;
    prove(vp, actual.data(), inputs.data(), h.data(), weights.data(), scratch.data());
    for (size_t d = 0; d <= E::degree; ++d) {
      alignas(32) uint8_t value[bytes]; expected[d].store1(value);
      if (memcmp(value, actual.data() + d * bytes, bytes)) {fprintf(stderr,"FAIL prover degree %zu\n",d);return false;}
    }
    alignas(32) uint8_t t[bytes] = {7};
    const F tf = F::load_dup(t);
    std::array<uint8_t, Eta * bytes> evaluated;
    for (size_t bit = 0; bit < Eta; ++bit) {
      F value = multiply(tags[bit], tf);
      alignas(32) uint8_t one[bytes] = {}; one[0] = (point >> bit) & 1u;
      value += F::load_dup(one);
      value.store1(evaluated.data() + bit * bytes);
    }
    alignas(32) uint8_t result[bytes], reference[bytes];
    verify(vp, result, evaluated.data(), h.data(), weights.data(), scratch.data());
    F value = expected[E::degree];
    for (size_t d = E::degree; d-- > 0;) value = reference_multiply(value, tf) + expected[d];
    value.store1(reference);
    if (memcmp(result, reference, bytes)) {fprintf(stderr,"FAIL Horner\n");return false;}
    // Compare optimized field reduction with the SDitH reference backend.
    alignas(32) uint8_t native[bytes];
    alignas(32) uint8_t high[bytes] = {};
    high[bytes - 1] = 0x80;  // Force reduction across the field modulus.
    vp->flambda_product(native, t, high);
    reference_multiply(tf, F::load_dup(high)).store1(reference);
    if (memcmp(native, reference, bytes)) return false;
    if(!E::certificate()){fprintf(stderr,"FAIL model certificate\n");return false;}
    if(!matrix_check(vp,&reference_backend)){fprintf(stderr,"FAIL matrix/keygen certificate\n");return false;}
    if(!folded_relation_check(vp,&reference_backend)){fprintf(stderr,"FAIL folded-relation certificate\n");return false;}
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if(!primary_scatter_certificate(vp)){fprintf(stderr,"FAIL primary-scatter certificate\n");return false;}
    if(!linear_pair_certificate(vp)){fprintf(stderr,"FAIL linear-pair basis certificate\n");return false;}
    if(!sparse_quad_certificate(vp)){fprintf(stderr,"FAIL sparse-quad basis certificate\n");return false;}
    if(!tail3_linear_certificate(vp)){fprintf(stderr,"FAIL tail3-linear basis certificate\n");return false;}
    if(!l1_packed_taylor_certificate(vp)){fprintf(stderr,"FAIL L1-packed-Taylor basis certificate\n");return false;}
    if(!l1_register_taylor_certificate(vp)){fprintf(stderr,"FAIL L1-register-Taylor certificate\n");return false;}
    if(!l1_fused_zeta_taylor_certificate(vp)){fprintf(stderr,"FAIL L1-fused-Zeta-Taylor certificate\n");return false;}
    if(!l3_fixed_zeta_certificate(vp)){fprintf(stderr,"FAIL L3-fixed-Zeta certificate\n");return false;}
    if(!l3_fused_zeta_taylor_certificate(vp)){fprintf(stderr,"FAIL L3-fused-Zeta-Taylor certificate\n");return false;}
    if(!l1_zeta_certificate(vp)){fprintf(stderr,"FAIL L1-Zeta basis certificate\n");return false;}
#endif
    if(!batch_check(vp)){fprintf(stderr,"FAIL aggregate/batch certificate\n");return false;}
#if defined(__x86_64__) && !defined(ONLY_REF_IMPLEMENTATION)
    if(!dense192_certificate(vp)){fprintf(stderr,"FAIL dense192 basis certificate\n");return false;}
#endif
    if(!verifier_monomial_certificate(vp)){fprintf(stderr,"FAIL verifier-monomial certificate\n");return false;}
    if(!dense_layout_certificate(vp)){fprintf(stderr,"FAIL degree-layout certificate\n");return false;}
    if(!dense_taylor3_certificate(vp)){fprintf(stderr,"FAIL dense-Taylor3 certificate\n");return false;}
    return true;
  }
};

template <typename Fn> auto dispatch(const signature_parameters* p, Fn&& fn) {
  switch (p->encoding_eta) {
    case 10: return fn.template operator()<10>();
    case 11: return fn.template operator()<11>();
    case 12:
      if(p->lambda==192)return fn.template operator()<13>();
      return fn.template operator()<12>();
    default: std::abort();
  }
}
} // namespace

EXPORT uint64_t new_modeling_memberships(uint64_t eta) {
  switch (eta) { case 10: return 2; case 11: return 3; case 12: return 4; default: return 0; }
}
EXPORT int new_modeling_check_profile(const signature_parameters* p) {
  return dispatch(p, [&]<size_t Eta>() {
    using M = model<Eta>;
    return p->lambda == 8 * M::bytes && p->rsd_n == M::n && p->rsd_w == M::w &&
           p->rsd_codim == M::r && p->encoding_degree == M::E::degree;
  });
}
EXPORT uint64_t new_modeling_tmp_bytes(const signature_parameters* p) {
  if (!p->encoding_eta) return 0;
  return dispatch(p, []<size_t Eta>() -> uint64_t {
    return (model<Eta>::batch+1) * sizeof(typename model<Eta>::F) * model<Eta>::E::monomial_count + 32;
  });
}
EXPORT uint64_t new_modeling_fold_relation_tmp_bytes(const signature_parameters* p) {
  if(p->encoding_eta!=11)return 0;
  using M=model<11>;
  constexpr size_t wide=M::w*M::E::monomial_count*32;
  constexpr size_t h=(M::n*M::bytes+31)&~size_t(31);
  return std::max<uint64_t>(wide,h+new_modeling_tmp_bytes(p))+31;
}
EXPORT void new_modeling_fold_for_relation(const signature_parameters* p,const vole_parameters* v,
    void* folded_y,const void* challenge,const void* seed,const void* y,void* scratch) {
  CREQUIRE(p->encoding_eta==11,"L3 folded relation profile");
  model<11>::fold_for_relation(v,folded_y,challenge,seed,y,scratch);
}
EXPORT void new_modeling_prove_folded_relation(const signature_parameters* p,const vole_parameters* v,
    void* accumulator,const void* inputs,const void* weights,void* scratch) {
  CREQUIRE(p->encoding_eta==11,"L3 folded relation profile");
  model<11>::relation_from_folded<true>(v,accumulator,inputs,weights,scratch);
}
EXPORT void new_modeling_verify_folded_relation(const signature_parameters* p,const vole_parameters* v,
    void* accumulator,const void* inputs,const void* weights,void* scratch) {
  CREQUIRE(p->encoding_eta==11,"L3 folded relation profile");
  model<11>::relation_from_folded<false>(v,accumulator,inputs,weights,scratch);
}
EXPORT void new_modeling_keygen(const signature_parameters* p, const vole_parameters* v,
    void* y, void* witness, const void* sk_seed, const void* pk_seed) {
  dispatch(p, [&]<size_t Eta>() { model<Eta>::keygen(v, y, witness, sk_seed, pk_seed); });
}
EXPORT void new_modeling_fold_matrix(const signature_parameters* p, const vole_parameters* v,
    void* h, void* folded_y,
    const void* challenge, const void* seed, const void* y) {
  dispatch(p, [&]<size_t Eta>() { model<Eta>::fold(v, h, folded_y, challenge, seed, y); });
}
EXPORT void new_modeling_prove_block(const signature_parameters* p, const vole_parameters* v, void* poly,
    const void* in, const void* h, const void* weights, void* scratch) {
  dispatch(p, [&]<size_t Eta>() { model<Eta>::prove(v, poly, in, h, weights, scratch); });
}
EXPORT void new_modeling_verify_block(const signature_parameters* p, const vole_parameters* v, void* out,
    const void* in, const void* h, const void* weights, void* scratch) {
  dispatch(p, [&]<size_t Eta>() { model<Eta>::verify(v, out, in, h, weights, scratch); });
}
EXPORT int new_modeling_arithmetic_check(const signature_parameters* p) {
  vole_parameters v;
  vole_parameters_init_with_variant(&v, p->lambda, p->tau, p->kappa, p->proofow_variant);
  return dispatch(p, [&]<size_t Eta>() { return model<Eta>::arithmetic_check(&v); });
}

EXPORT void new_modeling_prove_relation(const signature_parameters* p,const vole_parameters* v,
    void* accumulator,const void* inputs,const void* h,const void* weights,void* scratch) {
  dispatch(p,[&]<size_t Eta>() { model<Eta>::template relation<true>(v,accumulator,inputs,h,weights,scratch); });
}
EXPORT void new_modeling_verify_relation(const signature_parameters* p,const vole_parameters* v,
    void* accumulator,const void* inputs,const void* h,const void* weights,void* scratch) {
  dispatch(p,[&]<size_t Eta>() { model<Eta>::template relation<false>(v,accumulator,inputs,h,weights,scratch); });
}
