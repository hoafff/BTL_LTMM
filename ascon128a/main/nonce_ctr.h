#pragma once
#include <stdint.h>

uint64_t nonce_ctr_load(void);
void nonce_ctr_store(uint64_t v);
