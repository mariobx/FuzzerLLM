#include <stdint.h>
#include <stddef.h>
#include <string.h>

int decode_frame(const uint8_t *data, size_t size, uint8_t *out) {
    if (size < 4) {
        return -1;
    }
    if (data[0] != 0xAA) {
        return -2;
    }
    memcpy(out, data + 1, 3);
    return 0;
}
