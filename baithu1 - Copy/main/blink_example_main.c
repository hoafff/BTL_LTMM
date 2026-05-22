#include <stdio.h>
#include <string.h>
#include <errno.h>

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

// ====== CONFIG ======
#define WIFI_SSID       "Golden301"
#define WIFI_PASS       "Golden1234"

#define GATEWAY_IP      "192.168.31.4"   // PC Wi-Fi IPv4
#define GATEWAY_PORT    9000

#define DHT_GPIO        4                // DHT11 DATA -> GPIO4
// ====================

static const char *TAG = "DHT_TCP";

static EventGroupHandle_t s_wifi_event_group;
#define WIFI_CONNECTED_BIT BIT0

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
    if (wait_while_level(1, 300) < 0) return -10; // wait line go low
    if (wait_while_level(0, 300) < 0) return -11; // wait line go high
    if (wait_while_level(1, 300) < 0) return -12; // wait line go low (start data)

    // Read 40 bits
    for (int i = 0; i < 40; i++) {
        // each bit: ~50us low then high
        if (wait_while_level(0, 200) < 0) return -20; // wait low end -> goes high

        uint32_t high_us = 0;
        while (gpio_get_level(DHT_GPIO) == 1) {
            if (high_us++ > 200) break;
            esp_rom_delay_us(1);
        }

        int bit = (high_us > 45) ? 1 : 0; // 0~26us, 1~70us
        data[i / 8] <<= 1;
        data[i / 8] |= bit;
    }

    // checksum
    uint8_t sum = (uint8_t)(data[0] + data[1] + data[2] + data[3]);
    if (sum != data[4]) return -30;

    // DHT11: integer values
    *humi   = (float)data[0];
    *temp_c = (float)data[2];
    return 0;
}

// ---------- TCP send ----------
static int tcp_send_json(float t, float h, uint32_t ctr)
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

    uint32_t ts = (uint32_t)(esp_timer_get_time() / 1000000ULL);
    char msg[192];
    int n = snprintf(msg, sizeof(msg),
        "{\"dev\":\"esp32c3_01\",\"ctr\":%u,\"ts\":%u,\"temp\":%.1f,\"humi\":%.1f}\n",
        (unsigned)ctr, (unsigned)ts, t, h);

    int sent = send(sock, msg, n, 0);
    close(sock);

    if (sent < 0) {
        ESP_LOGW(TAG, "send() failed: errno=%d", errno);
        return -3;
    }
    return 0;
}

void app_main(void)
{
    ESP_ERROR_CHECK(nvs_flash_init());
    wifi_init_sta();

    // bật pull-up nội (hỗ trợ thêm nếu module pull-up yếu / dây hơi dài)
    gpio_set_pull_mode(DHT_GPIO, GPIO_PULLUP_ONLY);

    uint32_t ctr = 0;

    while (1) {
        vTaskDelay(pdMS_TO_TICKS(2000)); // DHT11 đọc chậm ~2s/lần

        float t = 0, h = 0;
        int rc = dht11_read(&t, &h);
        if (rc != 0) {
            ESP_LOGW(TAG, "DHT11 read failed rc=%d", rc);
            continue;
        }

        ctr++;
        ESP_LOGI(TAG, "DHT11: T=%.1fC H=%.1f%%", t, h);

        tcp_send_json(t, h, ctr);
    }
}
