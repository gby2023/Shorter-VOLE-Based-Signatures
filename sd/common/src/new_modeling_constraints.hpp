#ifndef NEW_MODELING_CONSTRAINTS_HPP
#define NEW_MODELING_CONSTRAINTS_HPP

// Fixed coefficient supports and interpolation for the model.
#include "new_modeling_encoding.hpp"

namespace new_modeling::constraints {
struct public_bit {
  uint8_t v=0;
  static constexpr public_bit set_zero(){return {};}
  constexpr public_bit& operator+=(const public_bit& b){v^=b.v;return *this;}
};
template<size_t Eta,size_t ActivePoints=(Eta==10?384:(Eta==11?550:295))> struct encoding : new_modeling::encoding_detail::encoding<Eta> {
  using B=new_modeling::encoding_detail::encoding<Eta>;
  static constexpr size_t active_points=ActivePoints;
  static_assert(active_points<=B::domain_size);
  static constexpr size_t membership_count=B::membership_count+(active_points<B::domain_size);
  // Appendix subset restriction: interpolating the omitted-point indicator
  // gives a degree-d polynomial zero precisely on the retained representatives.
  static constexpr const auto& membership_coefficients() {
    static constexpr auto coefficients_packed=[] {
    auto out=B::phi_packed;
    if constexpr(active_points<B::domain_size) {
      std::array<public_bit,B::domain_size> values{};
      std::array<public_bit,B::monomial_count> coefficients{};
      for(size_t i=active_points;i<B::domain_size;++i)values[i].v=1;
      B::template reconstruct_compact_fixed<B::domain_size>(values.data(),coefficients.data());
      for(size_t i=0;i<B::monomial_count;++i)
        out[i]|=uint8_t(coefficients[i].v<<B::membership_count);
    }
    return out;
    }();
    return coefficients_packed;
  }
  struct seed_schedule {
    std::array<uint16_t,B::monomial_count> ranks{};
    std::array<uint16_t,(size_t{1}<<membership_count)+1> offsets{};
  };
  static constexpr const auto& membership_seeds() {
    static_assert(Eta!=12);
    static constexpr auto schedule=[] {
      auto seed=membership_coefficients();
      for(size_t bit=0;bit<Eta;++bit)
        for(size_t i=B::zeta_schedule.offsets[bit];i<B::zeta_schedule.offsets[bit+1];++i)
          seed[B::zeta_schedule.destinations[i]]^=seed[B::zeta_schedule.sources[i]];
      seed_schedule out{};size_t used=0;
      for(size_t label=1;label<(size_t{1}<<membership_count);++label) {
        out.offsets[label]=used;
        for(size_t rank=0;rank<B::monomial_count;++rank)
          if(seed[rank]==label)out.ranks[used++]=rank;
      }
      out.offsets[size_t{1}<<membership_count]=used;
      return out;
    }();
    return schedule;
  }
  static bool certificate() {
    if constexpr(Eta==12)if(!B::right_inverse_is_valid())return false;
    const auto& phi=membership_coefficients();
    if constexpr(Eta!=12) {
      std::array<uint8_t,B::monomial_count> decoded{};
      const auto& seed=membership_seeds();
      for(size_t label=1;label<(size_t{1}<<membership_count);++label)
        for(size_t i=seed.offsets[label];i<seed.offsets[label+1];++i)
          decoded[seed.ranks[i]]=uint8_t(label);
      for(size_t bit=0;bit<Eta;++bit)
        for(size_t i=B::zeta_schedule.offsets[bit];i<B::zeta_schedule.offsets[bit+1];++i)
          decoded[B::zeta_schedule.destinations[i]]^=decoded[B::zeta_schedule.sources[i]];
      if(decoded!=phi)return false;
    }
    for(size_t x=0;x<B::universe_size;++x) {
      uint8_t value=0;
      for(size_t rank=0;rank<B::monomial_count;++rank)
        if((x&B::monomials[rank])==B::monomials[rank])value^=phi[rank];
      bool selected=false;
      for(size_t i=0;i<active_points;++i)selected|=B::points[i]==x;
      if((value==0)!=selected)return false;
    }
    return true;
  }
};
}
#endif
