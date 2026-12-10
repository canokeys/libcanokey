#include "canokey.h"
#include <assert.h>

static void feed(cnk_operation_t *operation, const uint8_t *response, size_t length) {
    uint32_t step = 0;
    assert(cnk_operation_advance(operation, response, length, &step, NULL) == CNK_OK);
}

static cnk_profile_t *probe_legacy_card(void) {
    const uint8_t ok[] = {0x90, 0};
    const uint8_t absent[] = {0x6d, 0};
    const uint8_t protected[] = {0x69, 0x82};
    const uint8_t firmware[] = {'3', '.', '0', '.', '3', 0x90, 0};
    const uint8_t piv_version[] = {5, 7, 0, 0x90, 0};
    cnk_operation_t *operation = NULL;
    uint32_t step = 0;
    assert(cnk_probe_device_new(CNK_PROBE_PIV, NULL, &operation, NULL) == CNK_OK);
    assert(cnk_operation_start(operation, &step, NULL) == CNK_OK);
    feed(operation, ok, sizeof(ok));
    feed(operation, firmware, sizeof(firmware));
    feed(operation, absent, sizeof(absent));
    feed(operation, absent, sizeof(absent));
    feed(operation, ok, sizeof(ok));
    feed(operation, piv_version, sizeof(piv_version));
    feed(operation, protected, sizeof(protected));
    cnk_profile_t *profile = NULL;
    assert(cnk_operation_take_profile(operation, &profile) == CNK_OK);
    cnk_operation_free(operation);
    return profile;
}

int main(void) {
    cnk_profile_t *profile = probe_legacy_card();
    const uint32_t defaults = (1u << CNK_ALGORITHM_RSA3072) | (1u << CNK_ALGORITHM_RSA4096) |
                              (1u << CNK_ALGORITHM_ED25519);
    cnk_piv_capabilities_v1 strict = {.struct_size = sizeof(strict)};
    cnk_piv_capabilities_v1 public_operations = {.struct_size = sizeof(public_operations)};
    assert(cnk_profile_piv_capabilities(profile, &strict) == CNK_OK);
    assert(cnk_profile_piv_sign_decrypt_capabilities(profile, &public_operations) == CNK_OK);
    assert(public_operations.algorithms == (strict.algorithms | defaults));
    assert(strict.unknown_algorithms == (public_operations.unknown_algorithms | defaults));
    assert(public_operations.features == strict.features);

    cnk_operation_options_v1 options = {sizeof(options), CNK_PIV_USE_EXISTING | CNK_ALLOW_EXTENDED,
                                        1024, 1024, 1024, 16};
    cnk_error_v1 error = {.struct_size = sizeof(error)};
    const uint8_t block[512] = {1};
    cnk_operation_t *signature = NULL;
    cnk_operation_t *plaintext = NULL;
    assert(cnk_piv_sign_new(profile, 0x9c, CNK_ALGORITHM_RSA4096, CNK_SIGN_RSA_BLOCK,
                           block, sizeof(block), NULL, &options, &signature, &error) == CNK_PROTOCOL_ERROR);
    assert(signature == NULL && error.kind == CNK_ERROR_CAPABILITY_UNKNOWN);

    options.flags |= CNK_PIV_ALLOW_LEGACY_DEFAULT_IDS;
    assert(cnk_piv_sign_new(profile, 0x9c, CNK_ALGORITHM_RSA4096, CNK_SIGN_RSA_BLOCK,
                           block, sizeof(block), NULL, &options, &signature, &error) == CNK_OK);
    assert(cnk_piv_decrypt_new(profile, 0x9d, CNK_ALGORITHM_RSA4096, block, sizeof(block),
                              NULL, &options, &plaintext, &error) == CNK_OK);
    cnk_piv_key_parameters_v1 parameters = {.struct_size = sizeof(parameters), .slot = 0x9c,
                                         .algorithm = CNK_ALGORITHM_RSA4096};
    cnk_operation_t *write = NULL;
    assert(cnk_piv_generate_key_new(profile, &parameters, NULL, &options, &write, &error) == CNK_INVALID_ARGUMENT);
    assert(write == NULL);
    cnk_profile_free(profile);

    cnk_operation_t *operations[] = {signature, plaintext};
    for (size_t index = 0; index < sizeof(operations) / sizeof(operations[0]); ++index) {
        cnk_operation_t *operation = operations[index];
        uint32_t step = 0;
        assert(cnk_operation_start(operation, &step, &error) == CNK_OK && step == CNK_STEP_EXCHANGE);
        uint8_t command[1024];
        size_t length = sizeof(command);
        assert(cnk_operation_command(operation, command, &length) == CNK_OK && length == 531);
        assert(command[0] == 0 && command[1] == 0x87 && command[2] == 0x16);
        assert(command[3] == (index == 0 ? 0x9c : 0x9d));
        assert(command[4] == 0 && command[5] == 2 && command[6] == 10);
        if (index == 0) {
            const uint8_t rejected[] = {0x6a, 0x86};
            assert(cnk_operation_advance(operation, rejected, sizeof(rejected), &step, &error) == CNK_PROTOCOL_ERROR);
            assert(error.phase == CNK_PHASE_COMMAND && (error.presence_flags & CNK_ERROR_HAS_SW));
            assert(error.status_word == 0x6a86);
        } else {
            uint8_t response[258] = {0x7c, 0x82, 2, 4, 0x82, 0x82, 2, 0};
            response[8] = 1;
            response[256] = 0x61;
            feed(operation, response, sizeof(response));
            length = sizeof(command);
            assert(cnk_operation_command(operation, command, &length) == CNK_OK);
            assert(length == 5 && command[0] == 0 && command[1] == 0xc0 && command[4] == 0);
            const uint8_t continuation[258] = {[256] = 0x61, [257] = 8};
            feed(operation, continuation, sizeof(continuation));
            const uint8_t final_response[] = {0, 0, 0, 0, 0, 0, 0, 2, 0x90, 0};
            feed(operation, final_response, sizeof(final_response));
            length = sizeof(command);
            assert(cnk_operation_result_copy_bytes(operation, command, &length) == CNK_OK);
            assert(length == 512 && command[0] == 1 && command[511] == 2);
        }
        assert(cnk_operation_command(operation, command, &length) == CNK_INVALID_STATE);
        cnk_operation_free(operation);
    }
    return 0;
}
