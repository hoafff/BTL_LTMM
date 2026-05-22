#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <inttypes.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/event_groups.h"

#include "esp_event.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "esp_timer.h"

#include "lwip/sockets.h"
#include "lwip/inet.h"

#include "driver/gpio.h"
#include "esp_rom_sys.h"   // esp_rom_delay_us
#include "esp_random.h"    // esp_fill_random()

#include "mbedtls/base64.h"
#include "crypto_aead.h"   // from ascon-c (component wrapper include)

#include "nonce_ctr.h"     // NVS-backed counter

// ====== CONFIG ======
#define WIFI_SSID       "Golden3011"
#define WIFI_PASS       "Golden1234"

#define GATEWAY_IP      "192.168.172.242"   // PC Wi-Fi IPv4
#define GATEWAY_PORT    9000

#define DHT_GPIO        4                // DHT11 DATA -> GPIO4
// ====================

static const char *TAG = "DHT_ASCON_TCP";

static EventGroupHandle_t s_wifi_event_group;
#define WIFI_CONNECTED_BIT BIT0

// --------- Demo key (DO NOT use hardcoded in real product) ---------
static const uint8_t g_key[CRYPTO_KEYBYTES] = {
    0x00,0x01,0x02,0x03,0x04,0x05,0x06,0x07,
    0x08,0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f
};

// ---------- Wi-Fi (STA) ----------
static void wifi_event_handler(void *arg, esp_event_base_t event_base,
                               int32_t event_id, void *event_data)
{
    if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
        ESP_LOGW(TAG, "WiFi disconnected, retry...");
        esp_wifi_connect();
        xEventGroupClearBits(s_wifi_event_group, WIFI_CONNECTED_BIT);
    } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *event = (ip_event_got_ip_t *)event_data;
        ESP_LOGI(TAG, "Got IP: " IPSTR, IP2STR(&event->ip_info.ip));
        xEventGroupSetBits(s_wifi_event_group, WIFI_CONNECTED_BIT);
    }
}

static void wifi_init_sta(void)
{
    s_wifi_event_group = xEventGroupCreate();

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_handler, NULL, NULL));

    wifi_config_t wifi_config = {0};
    strncpy((char *)wifi_config.sta.ssid, WIFI_SSID, sizeof(wifi_config.sta.ssid));
    strncpy((char *)wifi_config.sta.password, WIFI_PASS, sizeof(wifi_config.sta.password));
    wifi_config.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_start());

    ESP_LOGI(TAG, "WiFi start, connecting to SSID=%s ...", WIFI_SSID);
    xEventGroupWaitBits(s_wifi_event_group, WIFI_CONNECTED_BIT, pdFALSE, pdTRUE, portMAX_DELAY);
}

// ---------- DHT11 (bit-bang) ----------
static inline int wait_while_level(int level, uint32_t timeout_us)
{
    uint32_t t = 0;
    while (gpio_get_level(DHT_GPIO) == level) {
        if (t++ > timeout_us) return -1;
        esp_rom_delay_us(1);
    }
    return 0;
}

static int dht11_read(float *temp_c, float *humi)
{
    uint8_t data[5] = {0};

    // Start: pull low >=18ms
    gpio_set_direction(DHT_GPIO, GPIO_MODE_OUTPUT);
    gpio_set_level(DHT_GPIO, 0);
    vTaskDelay(pdMS_TO_TICKS(20));

    // Pull high 20-40us then input
    gpio_set_level(DHT_GPIO, 1);
    esp_rom_delay_us(30);
    gpio_set_direction(DHT_GPIO, GPIO_MODE_INPUT);

    // Response: DHT pulls low then high then low
    if (wait_while_level(1, 300) < 0) return -10;
    if (wait_while_level(0, 300) < 0) return -11;
    if (wait_while_level(1, 300) < 0) return -12;

    // Read 40 bits
    for (int i = 0; i < 40; i++) {
        if (wait_while_level(0, 200) < 0) return -20;

        uint32_t high_us = 0;
        while (gpio_get_level(DHT_GPIO) == 1) {
            if (high_us++ > 200) break;
            esp_rom_delay_us(1);
        }

        int bit = (high_us > 45) ? 1 : 0;
        data[i / 8] <<= 1;
        data[i / 8] |= bit;
    }

    // checksum
    uint8_t sum = (uint8_t)(data[0] + data[1] + data[2] + data[3]);
    if (sum != data[4]) return -30;

    *humi   = (float)data[0];
    *temp_c = (float)data[2];
    return 0;
}

// ---------- Base64 helper ----------
static int b64_encode(char *out, size_t out_sz, const uint8_t *in, size_t in_sz)
{
    size_t olen = 0;
    int rc = mbedtls_base64_encode((unsigned char *)out, out_sz, &olen, in, in_sz);
    if (rc != 0) return rc;
    if (olen >= out_sz) return -1;
    out[olen] = '\0';
    return 0;
}

// ---------- Plaintext pack ----------
typedef struct __attribute__((packed)) {
    uint32_t ts;       // seconds since boot
    uint32_t ctr;      // message counter (app-level)
    int16_t  temp_x10; // 25.0C -> 250
    int16_t  humi_x10; // 60.0% -> 600
} sensor_plain_t;

// ---------- Helpers: big-endian u64 ----------
static void put_u64_be(uint8_t out[8], uint64_t x)
{
    for (int i = 7; i >= 0; --i) {
        out[i] = (uint8_t)(x & 0xFF);
        x >>= 8;
    }
}

// ---------- Ascon AEAD: encrypt + pack JSON ----------
static int encrypt_and_pack_json(char *out, size_t out_sz,
                                 const char *dev_id,
                                 uint32_t app_ctr,
                                 uint64_t nonce_ctr64,
                                 float temp_c,
                                 float humi)
{
    // 1) Plaintext P
    sensor_plain_t P = {0};
    P.ts = (uint32_t)(esp_timer_get_time() / 1000000ULL);
    P.ctr = app_ctr;
    P.temp_x10 = (int16_t)(temp_c * 10.0f);
    P.humi_x10 = (int16_t)(humi * 10.0f);

    const uint8_t *m = (const uint8_t *)&P;
    const unsigned long long mlen = (unsigned long long)sizeof(P);

    // 2) Associated Data AD
    char ad_str[80];
    int ad_n = snprintf(ad_str, sizeof(ad_str), "dev=%s;sensor=dht11;fw=v1", dev_id);
    if (ad_n < 0) return -10;

    const uint8_t *ad = (const uint8_t *)ad_str;
    const unsigned long long adlen = (unsigned long long)ad_n;

    // 3) Nonce N (16 bytes): random(8) || ctr64_be(8)
    uint8_t nonce[CRYPTO_NPUBBYTES];
    esp_fill_random(nonce, 8);
    put_u64_be(nonce + 8, nonce_ctr64);

    // 4) Encrypt -> c = ct || tag
    uint8_t cbuf[128];
    unsigned long long clen = 0;

    if ((size_t)(mlen + CRYPTO_ABYTES) > sizeof(cbuf)) return -20;

    int rc = crypto_aead_encrypt(
        cbuf, &clen,
        m, mlen,
        ad, adlen,
        NULL,          // nsec not used
        nonce,
        g_key
    );
    if (rc != 0) return -30;
    if (clen < CRYPTO_ABYTES) return -31;

    size_t ct_len = (size_t)clen - (size_t)CRYPTO_ABYTES;
    const uint8_t *ct  = cbuf;
    const uint8_t *tag = cbuf + ct_len;

    // 5) Base64 encode parts
    char nonce_b64[96];
    char ad_b64[160];
    char ct_b64[192];
    char tag_b64[96];

    if (b64_encode(nonce_b64, sizeof(nonce_b64), nonce, sizeof(nonce)) != 0) return -40;
    if (b64_encode(ad_b64,    sizeof(ad_b64),    (const uint8_t *)ad_str, (size_t)adlen) != 0) return -41;
    if (b64_encode(ct_b64,    sizeof(ct_b64),    ct, ct_len) != 0) return -42;
    if (b64_encode(tag_b64,   sizeof(tag_b64),   tag, (size_t)CRYPTO_ABYTES) != 0) return -43;

    // 6) JSON line
    int n = snprintf(out, out_sz,
        "{"
        "\"dev\":\"%s\","
        "\"alg\":\"ascon128a\","
        "\"ctr\":%u,"
        "\"nonce_ctr64\":%" PRIu64 ","
        "\"nonce_b64\":\"%s\","
        "\"ad_b64\":\"%s\","
        "\"ct_b64\":\"%s\","
        "\"tag_b64\":\"%s\""
        "}\n",
        dev_id,
        (unsigned)app_ctr,
        (uint64_t)nonce_ctr64,
        nonce_b64, ad_b64, ct_b64, tag_b64
    );

    if (n <= 0 || (size_t)n >= out_sz) return -50;
    return 0;
}

// ---------- TCP send ----------
static int tcp_send_line(const char *line, size_t len)
{
    int sock = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (sock < 0) {
        ESP_LOGE(TAG, "socket() failed: errno=%d", errno);
        return -1;
    }

    struct sockaddr_in dest = {0};
    dest.sin_family = AF_INET;
    dest.sin_port = htons(GATEWAY_PORT);
    inet_pton(AF_INET, GATEWAY_IP, &dest.sin_addr);

    if (connect(sock, (struct sockaddr *)&dest, sizeof(dest)) != 0) {
        ESP_LOGW(TAG, "connect() to %s:%d failed: errno=%d", GATEWAY_IP, GATEWAY_PORT, errno);
        close(sock);
        return -2;
    }

    int sent = send(sock, line, len, 0);
    close(sock);

    if (sent < 0) {
        ESP_LOGW(TAG, "send() failed: errno=%d", errno);
        return -3;
    }
    return 0;
}

// ---------- Quick self-test (optional) ----------
static void test_ascon_once(void)
{
    uint8_t key[CRYPTO_KEYBYTES] = {0};
    uint8_t nonce[CRYPTO_NPUBBYTES] = {0};

    const uint8_t ad[] = "ad";
    const uint8_t msg[] = "hello";

    uint8_t c[64];
    unsigned long long clen = 0;

    int rc = crypto_aead_encrypt(
        c, &clen,
        msg, (unsigned long long)strlen((const char *)msg),
        ad, (unsigned long long)strlen((const char *)ad),
        NULL,
        nonce,
        key
    );

    ESP_LOGI(TAG, "Ascon test encrypt rc=%d clen=%llu", rc, clen);
}

void app_main(void)
{
    ESP_ERROR_CHECK(nvs_flash_init());
    wifi_init_sta();

    gpio_set_pull_mode(DHT_GPIO, GPIO_PULLUP_ONLY);

    test_ascon_once();

    // Load persistent nonce counter from NVS (survives reboot)
    uint64_t nonce_ctr64 = nonce_ctr_load();
    ESP_LOGI(TAG, "Loaded nonce_ctr64=%" PRIu64, nonce_ctr64);

    uint32_t app_ctr = 0;

    while (1) {
        vTaskDelay(pdMS_TO_TICKS(2000));

        float t = 0, h = 0;
        int rc = dht11_read(&t, &h);
        if (rc != 0) {
            ESP_LOGW(TAG, "DHT11 read failed rc=%d", rc);
            continue;
        }

        app_ctr++;
        nonce_ctr64++;
        nonce_ctr_store(nonce_ctr64);

        ESP_LOGI(TAG, "DHT11: T=%.1fC H=%.1f%% app_ctr=%u nonce_ctr64=%" PRIu64,
                 t, h, (unsigned)app_ctr, nonce_ctr64);

        char msg[512];
        int erc = encrypt_and_pack_json(msg, sizeof(msg), "esp32c3_01",
                                       app_ctr, nonce_ctr64, t, h);
        if (erc != 0) {
            ESP_LOGW(TAG, "encrypt_and_pack_json failed erc=%d", erc);
            continue;
        }

        tcp_send_line(msg, strlen(msg));
    }
}
