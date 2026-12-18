#include "api.hpp"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <memory>
#include <stdexcept>
#include <vector>

static uint64_t now_ns() {
  timespec t{};
  asm volatile("" ::: "memory");
  if (clock_gettime(CLOCK_MONOTONIC, &t)) throw std::runtime_error("clock_gettime failed");
  asm volatile("" ::: "memory");
  return uint64_t(t.tv_sec)*1000000000ULL + uint64_t(t.tv_nsec);
}
static void observe(const void* data, bool& result) {
  // Keep outputs observable across LTO and keep work inside the clock boundaries.
  asm volatile("" : "+r"(result) : "g"(data) : "memory");
}
static void next_entropy(std::vector<uint8_t>& entropy) {
  for (auto& byte : entropy) if (++byte != 0) break;
}
struct Aligned {
  uint8_t* p = nullptr;
  explicit Aligned(std::size_t n) {
    if (posix_memalign(reinterpret_cast<void**>(&p), 64, std::max(n, std::size_t(64))))
      throw std::bad_alloc();
    // Scratch is only capacity. No cryptographic preparation is performed here.
  }
  ~Aligned() { std::free(p); }
};
int main(int argc, char** argv) {
  try {
    // Link and initialize GCC's CPU detection before any native API dispatch.
    __builtin_cpu_init();
    if (argc != 4) throw std::runtime_error("usage: bench_unified PARAMETER ITERATIONS WARMUP_MS");
    char* end = nullptr; errno = 0;
    const auto n = std::strtoull(argv[2], &end, 10);
    if (errno || *end || !n || n > 1000000) throw std::runtime_error("invalid iterations");
    errno = 0;
    const auto warmup_ms = std::strtoull(argv[3], &end, 10);
    if (errno || *end || !warmup_ms || warmup_ms > 60000)
      throw std::runtime_error("invalid warmup duration");
    const uint64_t warmup_min_ns = warmup_ms * 1000000ULL;
    const BenchApi* a = bench_api(argv[1]);
    if (!a) throw std::runtime_error("unsupported parameter");
    std::vector<uint8_t> pk(a->public_key_bytes), sk(a->secret_key_bytes), sig(a->signature_bytes);
    std::vector<uint8_t> key_entropy(a->key_entropy_bytes, 0), entropy(a->sign_entropy_bytes, 0);
    if (entropy.size() < 2) throw std::runtime_error("entropy buffer too short");
    Aligned scratch(a->scratch_bytes);
    const uint8_t message[] = "Hello World!";
    const auto len = sizeof(message)-1;
    if (!a->keygen(*a, pk.data(), sk.data(), key_entropy.data(), scratch.p))
      throw std::runtime_error("keygen failed");
    // Duration-based warmup, following Catch2's benchmarkWarmupTime policy.
    // The default is 100 ms for each operation; every call uses the complete API.
    uint64_t warmup_calls = 0, warmup_sign_ns = 0, warmup_verify_ns = 0;
    entropy.back() = 0x80; // Separate counter range for warmup.
    do {
      next_entropy(entropy);
      const auto t0 = now_ns();
      bool signed_ok = a->sign(*a, sig.data(), message, len, sk.data(), entropy.data(), scratch.p);
      observe(sig.data(), signed_ok);
      const auto t1 = now_ns();
      const auto t2 = now_ns();
      bool verified = a->verify(*a, sig.data(), message, len, pk.data(), scratch.p);
      observe(sig.data(), verified);
      const auto t3 = now_ns();
      if (!signed_ok || !verified) throw std::runtime_error("warmup signature failed");
      warmup_sign_ns += t1-t0; warmup_verify_ns += t3-t2; ++warmup_calls;
    } while (warmup_sign_ns < warmup_min_ns || warmup_verify_ns < warmup_min_ns);
    std::fill(entropy.begin(), entropy.end(), 0); // Same measured entropy sequence for all three.
    std::vector<uint64_t> sign_ns(n), verify_ns(n);
    uint64_t sign_sum = 0, verify_sum = 0;
    for (unsigned long long i=0; i<n; ++i) {
      next_entropy(entropy);
      const auto t0 = now_ns();
      bool signed_ok = a->sign(*a, sig.data(), message, len, sk.data(), entropy.data(), scratch.p);
      observe(sig.data(), signed_ok);
      const auto t1 = now_ns();
      const auto t2 = now_ns();
      bool verified = a->verify(*a, sig.data(), message, len, pk.data(), scratch.p);
      observe(sig.data(), verified);
      const auto t3 = now_ns();
      if (!signed_ok || !verified) throw std::runtime_error("measured signature failed");
      sign_ns[i] = t1-t0; verify_ns[i] = t3-t2;
      sign_sum += sign_ns[i]; verify_sum += verify_ns[i];
    }
    uint8_t changed[sizeof(message)]; std::memcpy(changed, message, sizeof(message)); changed[0] ^= 1;
    if (a->verify(*a, sig.data(), changed, len, pk.data(), scratch.p))
      throw std::runtime_error("modified message accepted");
    sig[0] ^= 1;
    if (a->verify(*a, sig.data(), message, len, pk.data(), scratch.p))
      throw std::runtime_error("modified signature accepted");
    std::printf("META,%s,%s,%s,%zu,%zu,%zu,%s\n", a->implementation,a->parameter,
      a->baseline_parameter,a->public_key_bytes,a->secret_key_bytes,a->signature_bytes,
      a->algorithm_parameters);
    std::printf("WARMUP,%s,%s,%llu,%llu,%llu,%llu\n",a->implementation,a->parameter,
      (unsigned long long)warmup_calls,(unsigned long long)warmup_sign_ns,
      (unsigned long long)warmup_verify_ns,(unsigned long long)warmup_min_ns);
    std::printf("MEAN,%s,%s,%llu,%.9f,%.9f\n",a->implementation,a->parameter,n,
      double(sign_sum)/double(n)/1e6,double(verify_sum)/double(n)/1e6);
    for (unsigned long long i=0;i<n;++i)
      std::printf("SAMPLE,%s,%s,%llu,%llu,%llu\n",a->implementation,a->parameter,i+1,
        (unsigned long long)sign_ns[i],(unsigned long long)verify_ns[i]);
    std::printf("CHECK,valid_signatures=%llu,changed_message=rejected,changed_signature=rejected\n",
      n+(unsigned long long)warmup_calls);
  } catch (const std::exception& e) {
    std::fprintf(stderr,"benchmark failed: %s\n",e.what()); return 1;
  }
}
