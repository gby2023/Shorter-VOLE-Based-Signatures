#pragma once
#include <cstddef>
#include <cstdint>

// This is the only interface used by the shared timing object.
struct BenchApi {
  const char* implementation;
  const char* parameter;
  const char* baseline_parameter;
  const char* algorithm_parameters;
  std::size_t public_key_bytes, secret_key_bytes, signature_bytes;
  std::size_t key_entropy_bytes, sign_entropy_bytes, scratch_bytes;
  const void* parameters;
  bool (*keygen)(const BenchApi&, uint8_t*, uint8_t*, const uint8_t*, uint8_t*);
  bool (*sign)(const BenchApi&, uint8_t*, const uint8_t*, std::size_t,
               const uint8_t*, const uint8_t*, uint8_t*);
  bool (*verify)(const BenchApi&, const uint8_t*, const uint8_t*, std::size_t,
                 const uint8_t*, uint8_t*);
};
const BenchApi* bench_api(const char* parameter);
