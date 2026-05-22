idf_component_register(
    SRCS "blink_example_main.c"
    INCLUDE_DIRS "."
    REQUIRES esp_event esp_netif esp_wifi nvs_flash lwip esp_timer
    PRIV_REQUIRES esp_driver_gpio
)
