#include "nonce_ctr.h"
#include "nvs.h"

#define NS  "ascon"
#define KEY "ctr64"

uint64_t nonce_ctr_load(void)
{
    nvs_handle_t h;
    uint64_t v = 0;

    if (nvs_open(NS, NVS_READWRITE, &h) == ESP_OK) {
        (void)nvs_get_u64(h, KEY, &v);   // nếu chưa có key -> giữ v=0
        nvs_close(h);
    }
    return v;
}

void nonce_ctr_store(uint64_t v)
{
    nvs_handle_t h;
    if (nvs_open(NS, NVS_READWRITE, &h) == ESP_OK) {
        (void)nvs_set_u64(h, KEY, v);
        (void)nvs_commit(h);
        nvs_close(h);
    }
}
