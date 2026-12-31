#ifndef CANOKEY_TEST_SUPPORT_H
#define CANOKEY_TEST_SUPPORT_H

#include "canokey.h"
#include <assert.h>
#include <string.h>

static const uint8_t ok[] = {0x90, 0};

static inline void feed(cnk_operation_t *op, const uint8_t *data, size_t len) {
    uint32_t step = 0;
    assert(cnk_operation_advance(op, data, len, &step, NULL) == CNK_OK);
}

static inline void expect(cnk_operation_t *op, const uint8_t *cmd, size_t n) {
    size_t length = 0;
    assert(cnk_operation_command(op, NULL, &length) == CNK_OK && length == n);
    uint8_t buffer[128];
    length = sizeof(buffer);
    assert(cnk_operation_command(op, buffer, &length) == CNK_OK && length == n);
    assert(memcmp(buffer, cmd, n) == 0);
}

enum test_firmware { FW_3_1, FW_4_0 };

static inline cnk_profile_t *probe_with_config(enum test_firmware firmware,
                                               const uint8_t *config, size_t len) {
    const uint8_t fw3[] = "3.1.0\x90", fw4[] = "4.0.0\x90";
    const uint8_t absent[] = {0x6d, 0};
    // Keep the older PIV version on 3.1 to test independent RNG capability checks.
    const uint8_t piv3[] = {5, 7, 0, 0x90, 0}, piv4[] = {6, 1, 0, 0x90, 0};
    cnk_operation_t *op = NULL;
    uint32_t step = 0;
    assert(cnk_probe_device_new(CNK_PROBE_PIV, NULL, &op, NULL) == CNK_OK);
    assert(cnk_operation_start(op, &step, NULL) == CNK_OK);
    feed(op, ok, sizeof(ok));
    feed(op, firmware == FW_4_0 ? fw4 : fw3, sizeof(fw3));
    feed(op, absent, sizeof(absent));
    feed(op, absent, sizeof(absent));
    feed(op, ok, sizeof(ok));
    feed(op, firmware == FW_4_0 ? piv4 : piv3, sizeof(piv3));
    feed(op, config, len);
    cnk_profile_t *result = NULL;
    assert(cnk_operation_take_profile(op, &result) == CNK_OK);
    cnk_operation_free(op);
    return result;
}

static inline cnk_profile_t *test_profile(enum test_firmware firmware) {
    const uint8_t map3[] = {1, 0xe0, 5, 0x16, 0xe1, 0x53, 0x54, 0x55, 0x56, 0x57, 0x90, 0};
    const uint8_t map4[] = {1,    0xe0, 5,    0x16, 0xe1, 0x53, 0x15, 0x54, 0xe3,
                            0xe6, 0xe2, 0xe5, 0xe8, 0xe9, 0xe4, 0xe7, 0x90, 0};
    if (firmware == FW_4_0)
        return probe_with_config(firmware, map4, sizeof(map4));
    return probe_with_config(firmware, map3, sizeof(map3));
}

static inline void authenticate(cnk_operation_t *op) {
    uint32_t step = 0;
    assert(cnk_operation_start(op, &step, NULL) == CNK_OK);
    const uint8_t select[] = {0, 0xa4, 4, 0, 5, 0xa0, 0, 0, 3, 8};
    expect(op, select, sizeof(select));
    feed(op, ok, sizeof(ok));
    const uint8_t request[] = {0, 0x87, 0x0a, 0x9b, 4, 0x7c, 2, 0x80, 0};
    expect(op, request, sizeof(request));
    const uint8_t witness[] = {0x7c, 18,   0x80, 16,   0xdd, 0xa9, 0x7c, 0xa4, 0x86, 0x4c, 0xdf,
                               0xe0, 0x6e, 0xaf, 0x70, 0xa0, 0xec, 0x0d, 0x71, 0x91, 0x90, 0};
    feed(op, witness, sizeof(witness));
    const uint8_t response[] = {0,    0x87, 0x0a, 0x9b, 38,   0x7c, 36,   0x80, 16,
                                0,    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
                                0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x81, 16,
                                0,    0,    0,    0,    0,    0,    0,    0,    0,
                                0,    0,    0,    0,    0,    0,    0};
    expect(op, response, sizeof(response));
    const uint8_t proof[] = {0x7c, 18,   0x82, 16,   0x91, 0x62, 0x51, 0x82, 0x1c, 0x73, 0xa5,
                             0x22, 0xc3, 0x96, 0xd6, 0x27, 0x38, 1,    0x96, 7,    0x90, 0};
    feed(op, proof, sizeof(proof));
}

#endif
