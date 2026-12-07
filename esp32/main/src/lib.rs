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

//! The example of the ESP32 firmware, with the Rust API of rsnet (`scion::api`, `scion::quic`): connects to the
//! Wi-Fi, mounts the topology from SPIFFS and runs the UDP example (with the feature `endhost-api`, whose topology
//! comes from the endhost API), or with the feature `quic` (`CONFIG_CSNET_QUIC`)
//! the QUIC client example against `scripts/run-quic-server.sh`. The LED shows the state: blue while running, green
//! on success, red on failure.

mod idf;
#[cfg(feature = "quic")]
#[path = "../../../examples/simple_quic_client/client.rs"]
mod simple_quic_client;
mod udp;

use std::sync::OnceLock;
use std::thread;

use idf::{Led, esp_error_check};

/// The GPIO of the RGB LED of the board.
const BLINK_GPIO: i32 = 48;
/// The topology of the local AS, on the SPIFFS partition. With the endhost API, only the QUIC example reads it.
#[cfg_attr(all(feature = "endhost-api", not(feature = "quic")), allow(dead_code))]
const TOPOLOGY_PATH: &str = "/spiffs/topology.json";
/// The stack of the task of an example.
const TASK_STACK_SIZE: usize = 32 * 1024;

static LED: OnceLock<Led> = OnceLock::new();

/// Sets the color of the LED.
fn led(red: u32, green: u32, blue: u32) {
    if let Some(led) = LED.get() {
        led.set(red, green, blue);
    }
}

/// The task of the QUIC client example (examples/simple_quic_client/client.rs) against scripts/run-quic-server.sh.
#[cfg(feature = "quic")]
fn quic_example_task() {
    use std::net::SocketAddrV4;

    use scion::quic::Config;

    let config = Config {
        alpn: simple_quic_client::ALPN,
        server_name: None,
        ca_pem: None,
        local_addr: Some(SocketAddrV4::new(idf::station_ipv4(), 0).into()),
        policy: None,
        debug: cfg!(feature = "quic-debug"),
    };
    let result = simple_quic_client::simple_quic_client(TOPOLOGY_PATH, config);
    if let Err(message) = &result {
        println!("{message}");
    }
    println!(
        "QUIC example {}, minimum free heap: {} bytes",
        if result.is_ok() { "succeeded" } else { "failed" },
        idf::esp_get_minimum_free_heap_size()
    );
    if result.is_ok() {
        led(0, 1, 0);
    } else {
        led(1, 0, 0);
    }
}

/// Runs `task` in a task (a thread of the Rust standard library, which is a FreeRTOS task) with a stack of
/// `TASK_STACK_SIZE` bytes.
fn spawn_task(name: &str, task: fn()) {
    thread::Builder::new()
        .name(name.to_string())
        .stack_size(TASK_STACK_SIZE)
        .spawn(task)
        .expect("could not create the task");
}

/// The entry point of the application, called by ESP-IDF in the main task.
#[unsafe(no_mangle)]
pub extern "C" fn app_main() {
    esp_error_check!(idf::nvs_flash_init());
    esp_error_check!(idf::esp_netif_init());
    esp_error_check!(idf::esp_event_loop_create_default());

    let _ = LED.set(Led::new(BLINK_GPIO));
    led(0, 0, 1);

    // Configures Wi-Fi or Ethernet, as selected in menuconfig, see "Establishing Wi-Fi or Ethernet Connection" in
    // examples/protocols/README.md of ESP-IDF.
    esp_error_check!(idf::example_connect());

    // Mounts the SPIFFS partition with the topology
    let spiffs_conf = idf::SpiffsConf {
        base_path: c"/spiffs".as_ptr(),
        partition_label: std::ptr::null(),
        max_files: 1,
        format_if_mount_failed: false,
    };
    esp_error_check!(unsafe { idf::esp_vfs_spiffs_register(&spiffs_conf) });

    // The Rust standard library, which rsnet uses, wakes up its event loop with an eventfd.
    esp_error_check!(unsafe { idf::esp_vfs_eventfd_register(&idf::EVENTFD_CONFIG_DEFAULT) });

    // The validity of certificates (of QUIC and of an https endhost API) and of SCION paths depends on the time
    #[cfg(any(feature = "quic", feature = "endhost-api"))]
    {
        unsafe { idf::app_netif_sntp_init(c"pool.ntp.org".as_ptr()) };
        if idf::app_netif_sntp_sync_wait(15000) != idf::ESP_OK {
            println!("WARNING: time not synchronized");
        }
    }

    #[cfg(feature = "quic")]
    spawn_task("quic_example_task", quic_example_task);

    #[cfg(not(feature = "quic"))]
    spawn_task("example_task", udp::example_task);
}
