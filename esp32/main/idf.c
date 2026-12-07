// Copyright 2024 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// The calls of ESP-IDF whose configuration is filled by C macros, and the configuration of the example,, for the application in src/ (see src/idf.rs). Their
// structs depend on the version of the managed component led_strip (2.5 on ESP-IDF 5, 3.1 on ESP-IDF 6) and on the
// configuration (SNTP), so they are not redefined in Rust. One function per call.

#include "sdkconfig.h"

#include "esp_err.h"
#include "esp_idf_version.h"
#include "led_strip.h"

#if defined(CONFIG_CSNET_QUIC) || defined(CONFIG_CSNET_ENDHOST_API)
#include "freertos/FreeRTOS.h"
#if ESP_IDF_VERSION > ESP_IDF_VERSION_VAL(5, 1, 0)
#include "esp_netif_sntp.h"
#endif
#endif

// led_strip_new_rmt_device() as in the blink example of ESP-IDF
// https://github.com/espressif/esp-idf/blob/dbce23f8a449eb436b0b574726fe6ce9a6df67cc/examples/get-started/blink/main/blink_example_main.c#L44
esp_err_t app_led_strip_new_rmt_device(int gpio, uint32_t max_leds, uint32_t resolution_hz, led_strip_handle_t *strip)
{
	led_strip_config_t strip_config = {
		.strip_gpio_num = gpio,
		.max_leds = max_leds,
	};
	led_strip_rmt_config_t rmt_config = {
		.resolution_hz = resolution_hz,
		.flags.with_dma = false,
	};
	return led_strip_new_rmt_device(&strip_config, &rmt_config, strip);
}

#ifdef CONFIG_CSNET_ENDHOST_API
// The URL of the endhost API, CONFIG_CSNET_ENDHOST_API_URL of the csnet example menu
const char *app_endhost_api_url(void)
{
	return CONFIG_CSNET_ENDHOST_API_URL;
}

// The CA file of an https endhost API, CONFIG_CSNET_ENDHOST_API_CA_FILE of the csnet example menu
const char *app_endhost_api_ca_file(void)
{
	return CONFIG_CSNET_ENDHOST_API_CA_FILE;
}
#endif

#if defined(CONFIG_CSNET_QUIC) || defined(CONFIG_CSNET_ENDHOST_API)
// esp_netif_sntp_init() with ESP_NETIF_SNTP_DEFAULT_CONFIG(server). The server name must stay valid.
esp_err_t app_netif_sntp_init(const char *server)
{
#if ESP_IDF_VERSION > ESP_IDF_VERSION_VAL(5, 1, 0)
	esp_sntp_config_t config = ESP_NETIF_SNTP_DEFAULT_CONFIG(server);
	return esp_netif_sntp_init(&config);
#else
	(void)server;
	return ESP_OK;
#endif
}

// esp_netif_sntp_sync_wait(pdMS_TO_TICKS(timeout_ms))
esp_err_t app_netif_sntp_sync_wait(uint32_t timeout_ms)
{
#if ESP_IDF_VERSION > ESP_IDF_VERSION_VAL(5, 1, 0)
	return esp_netif_sntp_sync_wait(pdMS_TO_TICKS(timeout_ms));
#else
	(void)timeout_ms;
	return ESP_OK;
#endif
}
#endif
