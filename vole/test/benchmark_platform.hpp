#pragma once

#if defined(__APPLE__)
#include <pthread/qos.h>

#include <system_error>
#endif

namespace sdsign::test_helpers
{
inline void configure_benchmark_thread()
{
#if defined(__APPLE__)
    const int error = pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
    if (error != 0)
        throw std::system_error(error, std::generic_category(),
                                "failed to select user-interactive benchmark QoS");
#endif
}
} // namespace sdsign::test_helpers
