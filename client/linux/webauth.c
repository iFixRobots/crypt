// Linux stub for authenticated private remote image web sign-in.
#include <stdint.h>

uint64_t blood_crypt_web_auth_open(uint64_t host, uint64_t event,
                                   const uint8_t *start_url, uint64_t start_len,
                                   const uint8_t *target_url, uint64_t target_len,
                                   const uint8_t *domain, uint64_t domain_len) {
    (void)host; (void)event;
    (void)start_url; (void)start_len;
    (void)target_url; (void)target_len;
    (void)domain; (void)domain_len;
    return 0;
}

uint64_t blood_crypt_web_auth_take(uint8_t *out, uint64_t cap) {
    (void)out; (void)cap;
    return 0;
}
