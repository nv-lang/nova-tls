// SPDX-License-Identifier: MIT OR Apache-2.0
// Run repeatedly as separate processes to exercise concurrent first use.
#include <atomic>
#include <thread>
#include <cstdlib>
#include "psa/crypto.h"
#include "mbedtls/psa_util.h"
#ifndef MBEDTLS_THREADING_C
#error "Concurrent TLS requires a threaded mbedTLS build"
#endif

int main()
{
    constexpr int count = 8;
    std::atomic<int> ready{0};
    std::thread workers[count];
    for (auto &worker : workers) {
        worker = std::thread([&] {
            ++ready;
            while (ready.load() < count) std::this_thread::yield();
            unsigned char bytes[64];
            for (int i = 0; i < 256; ++i) {
                if (psa_crypto_init() != PSA_SUCCESS ||
                    psa_generate_random(bytes, sizeof bytes) != PSA_SUCCESS)
                    std::abort();
            }
        });
    }
    for (auto &worker : workers) worker.join();
    mbedtls_psa_crypto_free();
}
