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

//! The functions of ESP-IDF that the application calls, declared by hand from the headers of ESP-IDF v6.1.
//!
//! Only plain structs whose layout does not depend on the configuration are defined here. The calls whose
//! configuration ESP-IDF fills with C macros (the LED strip and SNTP) go through the C functions of `idf.c`.

use std::ffi::{CStr, c_char, c_int};
use std::net::Ipv4Addr;

/// `esp_err_t`
pub type EspErr = c_int;
/// `ESP_OK`
pub const ESP_OK: EspErr = 0;
/// `ESP_FAIL`
pub const ESP_FAIL: EspErr = -1;

/// `esp_vfs_spiffs_conf_t` (esp_spiffs.h)
#[repr(C)]
pub struct SpiffsConf {
    pub base_path: *const c_char,
    pub partition_label: *const c_char,
    pub max_files: usize,
    pub format_if_mount_failed: bool,
}

/// `esp_vfs_eventfd_config_t` (esp_vfs_eventfd.h)
#[repr(C)]
pub struct EventfdConfig {
    pub max_fds: usize,
}

/// `ESP_VFS_EVENTD_CONFIG_DEFAULT()`
pub const EVENTFD_CONFIG_DEFAULT: EventfdConfig = EventfdConfig { max_fds: 5 };

/// `esp_netif_ip_info_t` (esp_netif_types.h): IPv4 addresses (`esp_ip4_addr_t`) in network byte order
#[repr(C)]
#[derive(Default)]
pub struct NetifIpInfo {
    pub ip: u32,
    pub netmask: u32,
    pub gw: u32,
}

/// `esp_netif_t`
#[repr(C)]
pub struct EspNetif {
    _private: [u8; 0],
}

/// `struct led_strip_t`, the target of `led_strip_handle_t`
#[repr(C)]
pub struct LedStrip {
    _private: [u8; 0],
}

/// `EXAMPLE_NETIF_DESC_STA` (protocol_examples_common.h)
pub const EXAMPLE_NETIF_DESC_STA: &CStr = c"example_netif_sta";

unsafe extern "C" {
    // nvs_flash.h, esp_netif.h, esp_event.h
    pub safe fn nvs_flash_init() -> EspErr;
    pub safe fn esp_netif_init() -> EspErr;
    pub safe fn esp_event_loop_create_default() -> EspErr;
    pub fn esp_netif_get_ip_info(esp_netif: *mut EspNetif, ip_info: *mut NetifIpInfo) -> EspErr;

    // protocol_examples_common.h
    pub safe fn example_connect() -> EspErr;
    pub fn get_example_netif_from_desc(desc: *const c_char) -> *mut EspNetif;

    // esp_spiffs.h, esp_vfs_eventfd.h
    pub fn esp_vfs_spiffs_register(conf: *const SpiffsConf) -> EspErr;
    pub fn esp_vfs_eventfd_register(config: *const EventfdConfig) -> EspErr;

    // esp_system.h
    #[cfg_attr(not(feature = "quic"), allow(dead_code))]
    pub safe fn esp_get_minimum_free_heap_size() -> u32;

    // esp_err.h: the failure of ESP_ERROR_CHECK()
    pub fn _esp_error_check_failed(
        rc: EspErr, file: *const c_char, line: c_int, function: *const c_char, expression: *const c_char,
    ) -> !;

    // led_strip.h (managed component espressif/led_strip)
    pub fn led_strip_set_pixel(strip: *mut LedStrip, index: u32, red: u32, green: u32, blue: u32) -> EspErr;
    pub fn led_strip_refresh(strip: *mut LedStrip) -> EspErr;
    pub fn led_strip_clear(strip: *mut LedStrip) -> EspErr;

    // idf.c
    pub fn app_led_strip_new_rmt_device(
        gpio: c_int, max_leds: u32, resolution_hz: u32, strip: *mut *mut LedStrip,
    ) -> EspErr;
    #[cfg(any(feature = "quic", feature = "endhost-api"))]
    pub fn app_netif_sntp_init(server: *const c_char) -> EspErr;
    #[cfg(any(feature = "quic", feature = "endhost-api"))]
    pub safe fn app_netif_sntp_sync_wait(timeout_ms: u32) -> EspErr;
}

/// `ESP_ERROR_CHECK()`: aborts with the message of ESP-IDF if the `esp_err_t` is not `ESP_OK`.
macro_rules! esp_error_check {
    ($call:expr) => {{
        let rc: $crate::idf::EspErr = $call;
        if rc != $crate::idf::ESP_OK {
            unsafe {
                $crate::idf::_esp_error_check_failed(
                    rc,
                    concat!(file!(), "\0").as_ptr().cast(),
                    line!() as ::std::ffi::c_int,
                    concat!(module_path!(), "\0").as_ptr().cast(),
                    concat!(stringify!($call), "\0").as_ptr().cast(),
                )
            }
        }
    }};
}
pub(crate) use esp_error_check;

/// The LED strip of the board, with one LED.
pub struct Led(*mut LedStrip);

// The handle is only used by one task at a time: app_main, then the task of the example
unsafe impl Send for Led {}
unsafe impl Sync for Led {}

impl Led {
    /// Creates the LED strip on the GPIO `gpio` (RMT, 10 MHz, as in the blink example of ESP-IDF) and turns it off.
    pub fn new(gpio: c_int) -> Led {
        let mut strip = std::ptr::null_mut();
        esp_error_check!(unsafe { app_led_strip_new_rmt_device(gpio, 1, 10 * 1000 * 1000, &mut strip) });
        unsafe { led_strip_clear(strip) };
        Led(strip)
    }

    /// Sets the color of the LED.
    pub fn set(&self, red: u32, green: u32, blue: u32) {
        unsafe {
            led_strip_set_pixel(self.0, 0, red, green, blue);
            led_strip_refresh(self.0);
        }
    }
}

/// The IPv4 address of the Wi-Fi station interface that `example_connect()` brought up.
pub fn station_ipv4() -> Ipv4Addr {
    let netif = unsafe { get_example_netif_from_desc(EXAMPLE_NETIF_DESC_STA.as_ptr()) };
    esp_error_check!(if netif.is_null() { ESP_FAIL } else { ESP_OK });
    let mut ip_info = NetifIpInfo::default();
    esp_error_check!(unsafe { esp_netif_get_ip_info(netif, &mut ip_info) });
    Ipv4Addr::from(ip_info.ip.to_ne_bytes())
}

#[cfg(feature = "endhost-api")]
unsafe extern "C" {
    // idf.c
    safe fn app_endhost_api_url() -> *const core::ffi::c_char;
    safe fn app_endhost_api_ca_file() -> *const core::ffi::c_char;
}

/// The URL of the endhost API, `CONFIG_CSNET_ENDHOST_API_URL` of the csnet example menu.
#[cfg(feature = "endhost-api")]
pub fn endhost_api_url() -> String {
    // SAFETY: the URL is a string constant of the configuration
    unsafe { CStr::from_ptr(app_endhost_api_url()) }.to_string_lossy().into_owned()
}

/// The CA file of an https endhost API, `CONFIG_CSNET_ENDHOST_API_CA_FILE` of the csnet example menu, `None` if it is
/// empty.
#[cfg(feature = "endhost-api")]
pub fn endhost_api_ca_file() -> Option<String> {
    // SAFETY: the path is a string constant of the configuration
    let file = unsafe { CStr::from_ptr(app_endhost_api_ca_file()) }.to_string_lossy().into_owned();
    (!file.is_empty()).then_some(file)
}
