#include "tlv_codec.h"

int tlv_decode_all(const uint8_t *buf, size_t buf_len, tlv_record_t *out, size_t max_out, size_t *written) {
    if (!buf || !out || !written) {
        return -1;
    }
    size_t pos = 0;
    size_t count = 0;
    while (pos < buf_len && count < max_out) {
        if (buf_len - pos < 3) {
            return -2;
        }
        uint8_t tag = buf[pos];
        uint16_t len = (uint16_t)((buf[pos + 1] << 8) | buf[pos + 2]);
        pos += 3;
        if (len > buf_len - pos) {
            return -3;
        }
        out[count].tag = tag;
        out[count].len = len;
        out[count].val = buf + pos;
        pos += len;
        count++;
    }
    *written = count;
    return 0;
}
