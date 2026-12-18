project('sdsign', ['c', 'cpp'],
  version : '0.1.0',
  license : 'MIT',
  default_options : [
    'c_std=c23',
    'cpp_std=c++23',
    'warning_level=3',
    'b_ndebug=false',
  ],
)

# Disable libstdc++ debug assertions in release-style benchmark builds.
add_project_arguments('-U_GLIBCXX_ASSERTIONS', language : 'cpp')

cc = meson.get_compiler('c')
cxx = meson.get_compiler('cpp')
if not meson.is_cross_build()
  if host_machine.system() == 'darwin' and host_machine.cpu_family() == 'aarch64'
    native_flags = ['-mcpu=native']
  else
    native_flags = ['-march=native', '-mtune=native']
  endif
  add_global_arguments(cc.get_supported_arguments(native_flags), language : 'c')
  add_global_arguments(cxx.get_supported_arguments(native_flags), language : 'cpp')
endif


# Flags from the old Makefile
#   'mtune=native',
# CFLAGS+=-g -O2 -march=native -mtune=native -std=c11
# CPPFLAGS+=-DHAVE_OPENSSL -DNDEBUG -MMD -MP -MF $*.d
# -pedantic-errors
# -Wall -Wexte
# -Wno-ignored-attributes

sdsign_include_dirs = include_directories(['.', 'src'])
sdsign_lib_include_dirs = include_directories(['.', 'src', 'lib', 'lib/sha3'])

randomness_dep = declare_dependency(
  link_with : static_library(
    'randomness',
    'src/randomness.c',
    'lib/drng.c',
    include_directories : sdsign_lib_include_dirs,
  ),
  include_directories : sdsign_lib_include_dirs,
)

sdsign_deps = [
  randomness_dep,
  subproject('xkcp').get_variable('xkcp_dep'),
]
sdsign_cpp_args = ['-DSDSIGN_XOF_SHAKE']
if get_option('enable_profile')
  sdsign_cpp_args += ['-DSDSIGN_ENABLE_PROFILE', '-DSDSIGN_ENABLE_CST_PROFILE']
endif

sdsign_arch = host_machine.cpu_family()
if sdsign_arch == 'x86_64'
  sdsign_arch_sources = ['src/avx2/aes_impl.cpp']
elif sdsign_arch == 'aarch64'
  sdsign_arch_sources = ['src/aarch64/aes_impl.cpp']
else
  error('Unsupported architecture: ' + sdsign_arch)
endif

sdsign_sources = sdsign_arch_sources + [
  'src/sdsign.cpp',
  'src/sd_owf_proof.cpp',
  'src/pkp_owf.cpp',
  'src/keygen.cpp',
  'src/polynomials_constants.cpp',
  'src/profile.cpp',
  'src/sign.cpp',
  'src/verify.cpp',
  'src/small_vole.cpp',
  'src/vector_com.cpp',
  'src/vole_commit.cpp',
  'lib/sha3/KeccakHashtimes4.c',
  'lib/sha3/KeccakSpongetimes4.c',
]
sdsign_lib = static_library('sdsign',
  sdsign_sources,
  include_directories : sdsign_lib_include_dirs,
  cpp_args : sdsign_cpp_args,
  dependencies : sdsign_deps,
)
sdsign_dep = declare_dependency(
  link_with : sdsign_lib,
  include_directories : sdsign_lib_include_dirs,
  compile_args : sdsign_cpp_args,
  dependencies : sdsign_deps,
)

if get_option('enable_ring_signature')
  ring_sdsign_cpp_args = sdsign_cpp_args
  if get_option('enable_ring_profile')
    ring_sdsign_cpp_args += ['-DSDSIGN_RING_PROFILE']
  endif
  if get_option('ring_transcript_precompute')
    ring_sdsign_cpp_args += ['-DSDSIGN_RING_TRANSCRIPT_PRECOMPUTE=1']
  else
    ring_sdsign_cpp_args += ['-DSDSIGN_RING_TRANSCRIPT_PRECOMPUTE=0']
  endif
  ring_sdsign_lib = static_library('ring_sdsign',
    [
      'src/ring_signature/constraints.cpp',
      'src/ring_signature/keygen.cpp',
      'src/ring_signature/primitives.cpp',
      'src/ring_signature/profile.cpp',
      'src/ring_signature/sign.cpp',
      'src/ring_signature/verify.cpp',
    ],
    include_directories : sdsign_lib_include_dirs,
    cpp_args : ring_sdsign_cpp_args,
    dependencies : sdsign_deps,
  )
  ring_sdsign_dep = declare_dependency(
    link_with : ring_sdsign_lib,
    include_directories : sdsign_lib_include_dirs,
    compile_args : ring_sdsign_cpp_args,
    dependencies : [sdsign_dep],
  )
endif


subdir('test')
