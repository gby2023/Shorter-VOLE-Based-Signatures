#include "small_vole.inc"
#include "pkp_owf.hpp"
#include "rsd_parameters.hpp"

namespace sdsign
{

// clang-format off

#define SDSIGN_INSTANTIATE_VOLE_SENDER(...)                                                        \
    template void vole_sender<__VA_ARGS__>(                                                        \
        unsigned int, const block_secpar<__VA_ARGS__::secpar_v>* __restrict__, block128, uint32_t, \
        const vole_block* __restrict__, vole_block* __restrict__, vole_block* __restrict__)

#if defined(SDSIGN_API_PARAM_TYPE)
SDSIGN_INSTANTIATE_VOLE_SENDER(SDSIGN_API_PARAM_TYPE);
#else
SDSIGN_INSTANTIATE_VOLE_SENDER(pkp_128_s);
SDSIGN_INSTANTIATE_VOLE_SENDER(pkp_128_f);
SDSIGN_INSTANTIATE_VOLE_SENDER(pkp_192_s);
SDSIGN_INSTANTIATE_VOLE_SENDER(pkp_192_f);
SDSIGN_INSTANTIATE_VOLE_SENDER(pkp_256_s);
SDSIGN_INSTANTIATE_VOLE_SENDER(pkp_256_f);
#endif

#undef SDSIGN_INSTANTIATE_VOLE_SENDER

// clang-format on

} // namespace sdsign
