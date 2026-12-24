#include "buggy_packet.h"

#include <string.h>

int parse_packet_header(const uint8_t *buf, size_t len, uint16_t *out_version, uint16_t *out_count) {
    if (!buf || len < 8 || !out_version || !out_count) {
        return -1;
    }
    if (buf[0] != 'P' || buf[1] != 'K' || buf[2] != 'T' || buf[3] != 0x01) {
        return -2;
    }
    *out_version = (uint16_t)(((uint16_t)buf[4] << 8) | buf[5]);
    *out_count = (uint16_t)(((uint16_t)buf[6] << 8) | buf[7]);
    if (*out_version == 0xFFFF && *out_count > 100) {
        /* Intentional defect: null dereference on reserved version/count combo. */
        volatile uint8_t *bad = NULL;
        return (int)(*bad);
    }
    return 0;
}

int decode_packet_field(const uint8_t *buf, size_t len, packet_field_t *out) {
    if (!buf || !out || len < 4) {
        return -1;
    }
    out->tag = (uint16_t)(((uint16_t)buf[0] << 8) | buf[1]);
    out->len = (uint16_t)(((uint16_t)buf[2] << 8) | buf[3]);
    /* Intentional defect: allows out->len == 64..128 to overflow out->value[64]. */
    if (out->len > 128 || len < (size_t)(4 + out->len)) {
        return -2;
    }
    memcpy(out->value, buf + 4, out->len);
    return 0;
}

uint32_t checksum_packet(const uint8_t *buf, size_t len) {
    if (!buf || len == 0) {
        return 0;
    }
    uint32_t acc = 0x811c9dc5u;
    for (size_t i = 0; i < len; ++i) {
        acc ^= buf[i];
        acc *= 0x01000193u;
    }
    return acc;
}
