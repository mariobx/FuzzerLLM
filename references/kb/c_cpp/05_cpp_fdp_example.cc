/* 05_cpp_fdp_example.cc
 * Clean C++ libFuzzer harness using LLVM FuzzedDataProvider.
 * Build: clang++ -fsanitize=fuzzer,address,undefined -std=c++17 -g -O1 05_cpp_fdp_example.cc -o fuzz_target
 */
#include <fuzzer/FuzzedDataProvider.h>

#include <cstdint>
#include <string>

static int parse_token(const std::string &s) {
    if (s.empty()) {
        return -1;
    }
    try {
        return std::stoi(s);
    } catch (const std::exception &) {
        return -1;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzedDataProvider fdp(data, size);

    if (fdp.ConsumeBool()) {
        const std::string token = fdp.ConsumeRandomLengthString(64);
        (void)parse_token(token);
    } else {
        const auto raw = fdp.ConsumeRemainingBytesAsString();
        (void)parse_token(raw);
    }
    return 0;
}
