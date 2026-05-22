idf_component_register(
    SRCS "nonce_ctr.c" "blink_example_main.c"
    INCLUDE_DIRS "."
    REQUIRES esp_event esp_netif esp_wifi nvs_flash lwip esp_timer ascon
    PRIV_REQUIRES esp_driver_gpio mbedtls
)
