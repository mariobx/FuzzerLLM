/* Harder binary TLV codec fixture with nested length checks (C). */
#ifndef TLV_CODEC_H
#define TLV_CODEC_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t tag;
    uint16_t len;
    const uint8_t *val;
} tlv_record_t;

int tlv_decode_all(const uint8_t *buf, size_t buf_len, tlv_record_t *out, size_t max_out, size_t *written);

#endif
