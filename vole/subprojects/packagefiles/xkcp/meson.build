project('xkcp', 'c')

xkcp_c_compiler = meson.get_compiler('c')

include_dirs = [
  '.',
  'lib/common/',
  'lib/high/Keccak/',
  'lib/high/Keccak/FIPS202/',
  'lib/low/common/',
]

keccak_sources = [
  'lib/high/Keccak/FIPS202/KeccakHash.c',
  'lib/high/Keccak/KeccakSponge.c',
]

xkcp_arch = host_machine.cpu_family()
if xkcp_arch == 'x86_64'
  include_dirs += [
    'lib/low/KeccakP-1600/AVX2/',
    'lib/low/KeccakP-1600/common/',
    'lib/low/KeccakP-1600-times2/SIMD128/',
    'lib/low/KeccakP-1600-times2/SIMD128/SSSE3-u2/',
    'lib/low/KeccakP-1600-times4/AVX2/',
    'lib/low/KeccakP-1600-times4/AVX2/u12/',
    'lib/low/KeccakP-1600-times8/fallback-on4/',
  ]
  keccak_arch_sources = [
    'lib/low/KeccakP-1600/AVX2/KeccakP-1600-AVX2.s',
    'lib/low/KeccakP-1600-times2/SIMD128/KeccakP-1600-times2-SIMD128.c',
    'lib/low/KeccakP-1600-times4/AVX2/KeccakP-1600-times4-SIMD256.c',
  ]
elif xkcp_arch == 'aarch64'
  include_dirs += [
    'lib/low/KeccakP-1600/common/',
    'lib/low/KeccakP-1600-times4/fallback-on1/',
  ]
  keccak_arch_sources = [
    'lib/low/KeccakP-1600-times4/fallback-on1/KeccakP-1600-times4-on1.c',
  ]
  # The bundled ARMv8A assembly is accepted by GNU as but not by Clang's integrated assembler.
  # Keep a portable fallback for Apple platforms and Linux builds using Clang.
  if host_machine.system() == 'darwin' or xkcp_c_compiler.get_id() == 'clang'
    include_dirs += [
      'lib/low/KeccakP-1600/plain-64bits/',
      'lib/low/KeccakP-1600/plain-64bits/u6/',
    ]
    keccak_arch_sources += [
      'lib/low/KeccakP-1600/plain-64bits/KeccakP-1600-opt64.c',
    ]
  else
    include_dirs += [
      'lib/low/KeccakP-1600/ARMv8A/',
    ]
    keccak_arch_sources += [
      'lib/low/KeccakP-1600/ARMv8A/KeccakP-1600-armv8a-neon.s',
    ]
  endif
else
  error('Unsupported architecture: ' + xkcp_arch)
endif

xkcp_lib = static_library('xkcp', keccak_sources, keccak_arch_sources,
  include_directories : include_dirs)

xkcp_dep = declare_dependency(
  include_directories : include_dirs,
  link_with : xkcp_lib
)
