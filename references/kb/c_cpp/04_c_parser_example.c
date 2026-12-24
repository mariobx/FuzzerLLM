/* 04_c_parser_example.c
 * Clean C libFuzzer harness: size guard + null-terminated copy.
 * Build: clang -fsanitize=fuzzer,address,undefined -g -O1 04_c_parser_example.c -o fuzz_target
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

/* Function under test: parse a NUL-terminated C string. */
static int parse_token(const char *s) {
    if (s == NULL || *s == '\0') {
        return -1;
    }
    /* e.g. parse an integer token */
    char *end = NULL;
    long value = strtol(s, &end, 10);
    if (end == s) {
        return -1; /* no digits */
    }
    return (int)value;
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
    /* Guard: need at least 1 byte for a non-empty token. */
    if (Size < 1) {
        return 0;
    }

    /* Safe copy into a stack buffer + explicit NUL terminator. */
    char *buf = malloc(Size + 1);
    if (buf == NULL) {
        return 0;
    }
    memcpy(buf, Data, Size);
    buf[Size] = '\0';

    /* Call the target only with the validated, null-terminated string. */
    (void)parse_token(buf);

    free(buf);
    return 0;
}
