#include <cstdint>
#include <cstring>

namespace codec {
int parse_header(const uint8_t *buf, size_t len) {
    if (len < 2) {
        return -1;
    }
    if (buf[0] == 0xFF && buf[1] == 0x01) {
        return 1;
    }
    return 0;
}
}
