#include "vole_commit.inc"
#include "pkp_owf.hpp"
#include "rsd_parameters.hpp"

namespace sdsign
{

// clang-format off

#define SDSIGN_INSTANTIATE_VOLE_COMMIT(...)                                                        \
    template void vole_commit<__VA_ARGS__>(                                                        \
        block_secpar<__VA_ARGS__::secpar_v>, block128,                                             \
        block_secpar<__VA_ARGS__::secpar_v>* __restrict__, unsigned char* __restrict__,           \
        vole_block* __restrict__, vole_block* __restrict__, uint8_t* __restrict__,                \
        uint8_t* __restrict__)

#if defined(SDSIGN_API_PARAM_TYPE)
SDSIGN_INSTANTIATE_VOLE_COMMIT(SDSIGN_API_PARAM_TYPE);
#else
SDSIGN_INSTANTIATE_VOLE_COMMIT(pkp_128_s);
SDSIGN_INSTANTIATE_VOLE_COMMIT(pkp_128_f);
SDSIGN_INSTANTIATE_VOLE_COMMIT(pkp_192_s);
SDSIGN_INSTANTIATE_VOLE_COMMIT(pkp_192_f);
SDSIGN_INSTANTIATE_VOLE_COMMIT(pkp_256_s);
SDSIGN_INSTANTIATE_VOLE_COMMIT(pkp_256_f);
#endif

#undef SDSIGN_INSTANTIATE_VOLE_COMMIT

// clang-format on

} // namespace sdsign
