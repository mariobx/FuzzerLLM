#ifndef BUGGY_PACKET_H
#define BUGGY_PACKET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint16_t tag;
    uint16_t len;
    uint8_t value[64];
} packet_field_t;

int parse_packet_header(const uint8_t *buf, size_t len, uint16_t *out_version, uint16_t *out_count);
int decode_packet_field(const uint8_t *buf, size_t len, packet_field_t *out);
uint32_t checksum_packet(const uint8_t *buf, size_t len);

#ifdef __cplusplus
}
#endif

#endif
