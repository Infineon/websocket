# WebSocket Library - RFC 6455 Real-Time Connectivity Middleware for Infineon Platforms

# Overview

The WebSocket Library provides RFC 6455 compliant WebSocket client and server functionality for Infineon platforms, enabling full-duplex, real-time bidirectional communication over secured (WSS) and non-secured (WS) TCP connections.

The library builds on the [secure-sockets](https://github.com/Infineon/secure-sockets) library and the [wslay](https://github.com/tatsuhiro-t/wslay) WebSocket protocol implementation, and integrates with the ModusToolbox&trade; Wi-Fi connectivity stack so WebSocket runs on top of the underlying network stack. It supports FreeRTOS (lwIP + Mbed TLS) and ThreadX (NetXSecure) targets with an event-driven, thread-safe API.

Current release: v1.1.0 (see [RELEASE.md](./RELEASE.md) and [version.xml](./version.xml)).

# Features

- **RFC 6455 compliant client and server** with HTTP upgrade handshake, fragmented message handling, and automatic text/binary frame detection
- **Secured (WSS) and non-secured (WS) connections** over TCP with TLS/SSL, X.509 certificate validation, and optional client-certificate mutual authentication
- **Event-driven API** delivering asynchronous notifications for connect, close, message, ping/pong, error, and state-change events for both client and server roles
- **Multi-client server** supporting concurrent connections with per-client send/disconnect control and broadcast to all or a selected group of clients
- **Connection reliability** with PING/PONG keep-alive, bounded reconnection support, and robust resource cleanup
- **Configurable behavior** for frame/chunk size, send/receive timeouts, event queue size, and connection limits via `mtb_websocket_config.h`

# When to Use

Use this library when your application needs full-duplex, low-latency messaging over a single TCP connection on Infineon hardware, including:

- Real-time telemetry or command-and-control streams between an embedded device and a WebSocket server
- Devices acting as a WebSocket client to cloud or on-premise services over WSS
- Devices acting as a WebSocket server accepting multiple simultaneous inbound clients on a local network
- Secured deployments requiring TLS with RootCA validation and optional mutual authentication

# Prerequisites

## Hardware Requirements

This library runs on Infineon Wi-Fi-capable device families:

- **PSOC&trade; 6** with CYW43xxx Wi-Fi connectivity (FreeRTOS, lwIP, Mbed TLS)
- **PSOC&trade; Edge E84**
- **CYW955913** single-chip Wi-Fi + Bluetooth&reg; (ThreadX, NetXSecure)

The set of validated kits grows over time; see [RELEASE.md](./RELEASE.md) for the specific kits validated in each release.

### Software Requirements
This version of the library was validated for compatibility with the following software and tools:

| Software and Tools                                        | Version        |
| :---                                                      | :---           |
| ModusToolbox&trade; Software Environment                  | 3.9            |
| ModusToolbox&trade; Device Configurator                   | 5.90           |
| GCC Compiler                                              | 14.2.1         |
| IAR Compiler                                              | 9.50.2         |
| Arm Compiler 6                                            | 6.22           |
| LLVM compiler                                             | 22.1.0         |
| wslay library                                             | release-1.1.1  |

## Read Documentation First

- [WebSocket Reference Manual](https://Infineon.github.io/websocket/api_reference_manual/html/index.html) - Full API reference
- [connectivity-utilities Reference Manual](https://Infineon.github.io/connectivity-utilities/api_reference_manual/html/group__logging__utils.html) - `cy-log` logging APIs used to enable library logs
- [ModusToolbox&trade; software environment, quick start guide, documentation, and videos](https://www.infineon.com/modustoolbox)

## Choose Starting Template

Create an Empty application and then add the required libraries for your target platform.

## Add Required Libraries

The required libraries depend on your connection type. Add them using the ModusToolbox&trade; **Library Manager** (available in the ModusToolbox&trade; for VS Code extension and the Eclipse IDE), or by creating the corresponding `.mtb` files in the application's `deps` folder and running `make getlibs`.

**For Wi-Fi kits on FreeRTOS, lwIP, and Mbed TLS** &mdash; add `websocket` and `wifi-core-freertos-lwip-mbedtls` (which pulls in secure-sockets, wifi-connection-manager, FreeRTOS, lwIP, Mbed TLS, and other dependent modules):

```
# deps/wifi-core-freertos-lwip-mbedtls.mtb
https://github.com/Infineon/wifi-core-freertos-lwip-mbedtls#latest-v4.X#$$ASSET_REPO$$/wifi-core-freertos-lwip-mbedtls/latest-v4.X

# deps/websocket.mtb
https://github.com/Infineon/websocket#latest-v1.X#$$ASSET_REPO$$/websocket/latest-v1.X
```

**For CYW955913 (single-chip Wi-Fi + Bluetooth&reg;) kits** &mdash; add `websocket` and `wifi-core-threadx-cat5` (which pulls in secure-sockets, wifi-connection-manager, and other dependent modules):

```
# deps/wifi-core-threadx-cat5.mtb
https://github.com/Infineon/wifi-core-threadx-cat5#latest-v1.X#$$ASSET_REPO$$/wifi-core-threadx-cat5/latest-v1.X

# deps/websocket.mtb
https://github.com/Infineon/websocket#latest-v1.X#$$ASSET_REPO$$/websocket/latest-v1.X
```

After adding the libraries in the Library Manager (or creating the `.mtb` files), run `make getlibs` to fetch them.

Dependent libraries pulled automatically include [secure-sockets](https://github.com/Infineon/secure-sockets) and the [wslay](https://github.com/tatsuhiro-t/wslay) WebSocket protocol implementation.

## Configure Makefile (if applicable)

Define the required `COMPONENTS` for your platform.

For FreeRTOS-based (Wi-Fi lwIP + Mbed TLS) platforms:

```make
COMPONENTS=FREERTOS MBEDTLS LWIP SECURE_SOCKETS
```

For ThreadX-based platforms (CYW955913EVK-01):

```make
COMPONENTS=SECURE_SOCKETS
```

On the CM55 core of PSOC&trade; Edge E84 kits, each TLS connection requires 64 KB of non-cacheable memory. secure-sockets supports a single TLS connection by default; to support multiple concurrent TLS connections, set `CYCFG_MBEDTLS_BUFFER_SIZE` to a multiple of 64 KB (for example, 320 KB for five connections):

```make
DEFINES+=CYCFG_MBEDTLS_BUFFER_SIZE=320*1024
```

## Configure in the Tool (if applicable)

For FreeRTOS + lwIP + Mbed TLS targets, review and adjust the pre-defined configuration files bundled with the `wifi-core-freertos-lwip-mbedtls` library (in its `configs` folder). Configuration file changes are not required for CYW955913EVK-01.

## Add Headers

Include the following headers in your application source:

```c
#include "mtb_websocket.h"
#include "mtb_websocket_config.h"
```

# Quick Start

This quick start demonstrates a secured WebSocket client connect, send, receive, and disconnect flow. Follow these steps to get from an empty template to a working example:

1. Create an Empty application.
2. Add the required libraries for your platform profile using the Library Manager (or `.mtb` files in `deps/`), then run `make getlibs`.
3. Copy `mtb_websocket_config.h` from `mtb_shared/websocket/configs/` into your application and adjust the configuration macros as needed.
4. Update the application Makefile with the required `COMPONENTS` for your platform.
5. Initialize the library, create a client, register the event callback, and connect to the server.
6. Send and receive messages, then disconnect, delete the client, and deinitialize the library.

**Expected Outcome:** The board connects to the configured WebSocket server, exchanges messages through the event callback, and disconnects cleanly. See [Sample Code](#sample-code) for a complete example and [Expected Outcome](#expected-outcome) for the terminal output.

## Sample Code

This section provides a complete, runnable WebSocket client example with proper initialization, event handling, and resource cleanup.

**Applicable runtime environments:**
- **FreeRTOS** — supported on all Wi-Fi kits with lwIP and Mbed TLS. The full example below runs from a FreeRTOS task.
- **ThreadX** — supported on the CYW955913EVK-01 kit using the `wifi-core-threadx-cat5` library. Use the same API sequence shown below; only the RTOS task-creation code differs.
- **Bare Metal** — not applicable. This library requires an RTOS because it uses task, mutex, and event-queue primitives for the internal WebSocket event-processing thread.
- **Zephyr** — not supported by this library. Use FreeRTOS or ThreadX on Infineon platforms.

### FreeRTOS Example (main.c + task)

```c
/* Complete example: WebSocket client connect, send, receive, disconnect */
#include <string.h>
#include <stdio.h>
#include "cyabs_rtos.h"
#include "mtb_websocket.h"
#include "mtb_websocket_config.h"

#define ENABLE_TLS              (true)
#define WEBSOCKET_SERVER_HOST   "echo.websocket.org"
#define WEBSOCKET_SERVER_PORT   (443)             /* 80 for WS, 443 for WSS */
#define ROOT_CA_CERTIFICATE     "Paste RootCA certificate here"

static mtb_websocket_t                   websocket_client_handle = NULL;
static mtb_websocket_ssl_credentials_t   client_ssl_credentials;
static mtb_websocket_server_info_t       server_info =
{
    .hostname     = WEBSOCKET_SERVER_HOST,
    .port         = WEBSOCKET_SERVER_PORT,
    .hostname_len = sizeof(WEBSOCKET_SERVER_HOST) - 1
};

/* Event callback: invoked by the library for all WebSocket events. */
cy_rslt_t websocket_client_event_callback(mtb_websocket_t websocket_handle,
                                          const mtb_websocket_event_t *event,
                                          void *user_data)
{
    (void)websocket_handle;
    (void)user_data;

    switch (event->type)
    {
        case MTB_WEBSOCKET_EVENT_CONNECTED:
            printf("WebSocket connected to server\n");
            break;
        case MTB_WEBSOCKET_EVENT_MESSAGE:
            printf("Message received (%zu bytes): %.*s\n",
                   event->message.length,
                   (int)event->message.length,
                   event->message.data);
            break;
        case MTB_WEBSOCKET_EVENT_CLOSE:
            printf("WebSocket connection closed\n");
            break;
        case MTB_WEBSOCKET_EVENT_ERROR:
            printf("WebSocket error: 0x%lx\n", event->error.error_code);
            break;
        default:
            break;
    }
    return CY_RSLT_SUCCESS;
}

/* WebSocket client task. Assumes network connectivity is already established. */
void websocket_client_task(void *arg)
{
    cy_rslt_t   result;
    const char *message = "Hello, WebSocket Server!";

    (void)arg;

    /* Step 1: Initialize the WebSocket library. */
    result = mtb_websocket_init();
    if (result != CY_RSLT_SUCCESS)
    {
        printf("mtb_websocket_init failed: 0x%lx\n", result);
        vTaskDelete(NULL);
    }

    /* Step 2: Configure SSL credentials for a secure (WSS) connection. */
    if (ENABLE_TLS)
    {
        client_ssl_credentials.root_ca            = ROOT_CA_CERTIFICATE;
        client_ssl_credentials.root_ca_size       = strlen(ROOT_CA_CERTIFICATE) + 1;
        client_ssl_credentials.root_ca_location   = MTB_WEBSOCKET_CERT_KEY_LOCATION_RAM;
        client_ssl_credentials.cert_key_location  = MTB_WEBSOCKET_CERT_KEY_LOCATION_RAM;
        client_ssl_credentials.root_ca_verify_mode = MTB_WEBSOCKET_ROOTCA_VERIFY_REQUIRED;
    }

    /* Step 3: Create the client instance. */
    result = mtb_websocket_create_client(ENABLE_TLS ? &client_ssl_credentials : NULL,
                                         &websocket_client_handle);
    if (result != CY_RSLT_SUCCESS)
    {
        printf("mtb_websocket_create_client failed: 0x%lx\n", result);
        goto deinit;
    }

    /* Step 4: Register the event callback. */
    result = mtb_websocket_register_event_callback(websocket_client_handle,
                                                   websocket_client_event_callback,
                                                   NULL);
    if (result != CY_RSLT_SUCCESS)
    {
        printf("register_event_callback failed: 0x%lx\n", result);
        goto delete_client;
    }

    /* Step 5: Connect to the WebSocket server. */
    result = mtb_websocket_connect(websocket_client_handle, &server_info);
    if (result != CY_RSLT_SUCCESS)
    {
        printf("mtb_websocket_connect failed: 0x%lx\n", result);
        goto delete_client;
    }

    /* Step 6: Send a text message; responses arrive via the callback. */
    result = mtb_websocket_send(websocket_client_handle, MTB_WEBSOCKET_MSG_TEXT,
                                message, strlen(message));
    if (result != CY_RSLT_SUCCESS)
    {
        printf("mtb_websocket_send failed: 0x%lx\n", result);
    }

    cy_rtos_delay_milliseconds(5000);

    /* Step 7: Disconnect, delete, and deinitialize. */
    mtb_websocket_disconnect(websocket_client_handle);

delete_client:
    mtb_websocket_delete(websocket_client_handle);

deinit:
    mtb_websocket_deinit();
    printf("WebSocket session complete\n");
    vTaskDelete(NULL);
}
```

## Expected Outcome

When the Quick Start flow is configured correctly, you should observe:

Visual/Hardware Behavior:
- The board establishes network connectivity and opens a WebSocket connection to the configured server.
- The sent message is echoed back by the test server and delivered to the application through the event callback.
- The session disconnects gracefully and all resources are released.

Terminal Output:

```text
WebSocket library initialized
WebSocket connected to server
Message sent: Hello, WebSocket Server!
Message received (24 bytes): Hello, WebSocket Server!
WebSocket connection closed
WebSocket session complete
```

Performance Metrics:
- Connection keep-alive is maintained through PING/PONG control frames; the library automatically responds to server pings.
- Maximum message throughput and latency depend on network conditions, `MTB_WEBSOCKET_MAX_FRAME_SIZE`, `MTB_WEBSOCKET_MAX_CHUNK_SIZE`, and the send/receive timeout macros.
- Concurrent capacity is controlled by `MTB_MAX_NUM_OF_WEBSOCKET_CLIENTS` and `MTB_WEBSOCKET_MAX_CLIENTS_PER_SERVER`.

# Troubleshooting

- **Connection fails:** Verify the server hostname, port (80 for WS, 443 for WSS), and — for secure connections — the RootCA certificate and verification mode. Ensure the device already has network connectivity before calling `mtb_websocket_connect()`.
- **Secure (WSS) connection runs out of memory:** Each TLS connection needs 64 KB of non-cacheable memory. On PSOC&trade; Edge E84, set `CYCFG_MBEDTLS_BUFFER_SIZE` to a multiple of 64 KB matching the number of concurrent TLS connections.
- **No log output:** Add `DEFINES+=ENABLE_WEBSOCKET_LOGS` to the application Makefile and call `cy_log_init()` from the `cy-log` module (part of connectivity-utilities).
- **Large messages fail:** The maximum frame size is limited to 1 MB for memory management. For larger payloads, implement application-level message fragmentation.
- **WebSocket extensions not available:** Extensions such as per-message compression (permessage-deflate) are not supported. Advanced subprotocol negotiation must be handled by the application.
- **PKCS on secure platforms:** PKCS support is available as an option during the TLS connection step but is not validated; use it at your own risk.

# Related Code Examples

- [ModusToolbox&trade; WebSocket code examples](https://github.com/Infineon?q=mtb-example+websocket&type=repositories) - Keyword-filtered search for WebSocket examples across the supported platforms

# Configuration Reference

This section documents the configuration macros and build options for the library. Configure the macros by defining them in the application Makefile or by copying `mtb_websocket_config.h` into the application and editing it.

## WebSocket Library Macros

| Macro | Default | Description |
| :--- | :--- | :--- |
| `MTB_MAX_NUM_OF_WEBSOCKET_CLIENTS` | 2 | Maximum number of client instances supported simultaneously. |
| `MTB_WEBSOCKET_MAX_CLIENTS_PER_SERVER` | 5 | Maximum number of concurrent client connections per server instance. |
| `MTB_WEBSOCKET_MAX_FRAME_SIZE` | 65536 | Maximum WebSocket frame size in bytes for security and memory management. |
| `MTB_WEBSOCKET_MAX_CHUNK_SIZE` | 8192 | Maximum frame chunk size in bytes during reception. |
| `MTB_WEBSOCKET_MESSAGE_SEND_TIMEOUT_MS` | 1000 | WebSocket message send timeout in ms. |
| `MTB_WEBSOCKET_MESSAGE_RECEIVE_TIMEOUT_MS` | 500 | WebSocket message receive timeout in ms for partial data. |
| `MTB_WEBSOCKET_EVENT_QUEUE_SIZE` | 50 | Size of the internal event queue for WebSocket events. |
| `MTB_WEBSOCKET_EVENT_THREAD_PRIORITY` | `CY_RTOS_PRIORITY_NORMAL` | Priority of the WebSocket event-processing thread. |
| `MTB_WEBSOCKET_EVENT_THREAD_STACK_SIZE` | 8192 (8 KB) | Stack size in bytes for the WebSocket event-processing thread. |
| `MTB_WEBSOCKET_RECONNECT_DELAY_MS` | 1000 | Delay in ms between WebSocket reconnection attempts. |

## COMPONENT Flags

| Component | Description |
| :--- | :--- |
| `FREERTOS` | Required for FreeRTOS-based Wi-Fi (lwIP + Mbed TLS) applications. |
| `MBEDTLS` | Required for TLS support via Mbed TLS. |
| `LWIP` | Required for the lwIP network stack. |
| `SECURE_SOCKETS` | Required for all platforms. The only COMPONENT needed for CYW955913EVK-01. |

## Build Defines

| Define | Description |
| :--- | :--- |
| `ENABLE_WEBSOCKET_LOGS` | Enables debug log messages from the WebSocket library. Requires calling `cy_log_init()` from the `cy-log` module. |
| `CYCFG_MBEDTLS_BUFFER_SIZE` | Sets the non-cacheable TLS buffer size (multiple of 64 KB) to support multiple concurrent TLS connections on PSOC&trade; Edge E84. |

## API Call Sequence

### WebSocket client

Use the following API call sequence to connect a WebSocket client, exchange messages, and disconnect:

```text
+------------------------------------------+
|            mtb_websocket_init()          |
+------------------------------------------+
                     |
                     v
+------------------------------------------+
|      mtb_websocket_create_client()       |
+------------------------------------------+
                     |
                     v
+------------------------------------------+
|  mtb_websocket_register_event_callback() |
+------------------------------------------+
                     |
                     v
+------------------------------------------+
|          mtb_websocket_connect()         |
+------------------------------------------+
                     |
                     v
+------------------------------------------+
|    mtb_websocket_send() / receive        |
+------------------------------------------+
                     |
                     v
+------------------------------------------+
|        mtb_websocket_disconnect()        |
+------------------------------------------+
                     |
                     v
+------------------------------------------+
|          mtb_websocket_delete()          |
+------------------------------------------+
                     |
                     v
+------------------------------------------+
|          mtb_websocket_deinit()          |
+------------------------------------------+
```

### WebSocket server

Use the following API call sequence to start a WebSocket server, service connected clients, and stop the server:

```text
+------------------------------------------+
|            mtb_websocket_init()          |
+------------------------------------------+
                     |
                     v
+------------------------------------------+
|      mtb_websocket_create_server()       |
+------------------------------------------+
                     |
                     v
+------------------------------------------+
|  mtb_websocket_register_event_callback() |
+------------------------------------------+
                     |
                     v
+------------------------------------------+
|       mtb_websocket_server_start()       |
+------------------------------------------+
                     |
                     v
+------------------------------------------+
|  send / broadcast / receive per client   |
+------------------------------------------+
                     |
                     v
+------------------------------------------+
|        mtb_websocket_server_stop()       |
+------------------------------------------+
                     |
                     v
+------------------------------------------+
|          mtb_websocket_delete()          |
+------------------------------------------+
                     |
                     v
+------------------------------------------+
|          mtb_websocket_deinit()          |
+------------------------------------------+
```

### Reconnection

When the client receives a `MTB_WEBSOCKET_EVENT_CLOSE` or `MTB_WEBSOCKET_EVENT_ERROR` event and calls `mtb_websocket_disconnect()`, the client handle created with `mtb_websocket_create_client()` remains valid. To recover the session, re-establish the connection with `mtb_websocket_connect()` using a bounded retry loop:

```c
#define WEBSOCKET_MAX_RECONNECT_ATTEMPTS   (5u)

/* Call after receiving a close/error event and calling mtb_websocket_disconnect(). */
cy_rslt_t websocket_reconnect(mtb_websocket_t websocket_handle,
                              mtb_websocket_server_info_t *connect_info)
{
    cy_rslt_t result = CY_RSLT_SUCCESS;

    for (uint32_t attempt = 1; attempt <= WEBSOCKET_MAX_RECONNECT_ATTEMPTS; attempt++)
    {
        printf("WebSocket reconnect attempt %lu of %d...\n",
               (unsigned long)attempt, WEBSOCKET_MAX_RECONNECT_ATTEMPTS);

        result = mtb_websocket_connect(websocket_handle, connect_info);
        if (result == CY_RSLT_SUCCESS)
        {
            printf("WebSocket reconnected.\n");
            return result;
        }

        cy_rtos_delay_milliseconds(MTB_WEBSOCKET_RECONNECT_DELAY_MS);
    }

    printf("WebSocket reconnect failed after %d attempts.\n",
           WEBSOCKET_MAX_RECONNECT_ATTEMPTS);
    return result;
}
```

## Log Messages

To enable logs:

1. Add to the application Makefile:

```make
DEFINES+=ENABLE_WEBSOCKET_LOGS
```

2. Call `cy_log_init()` from the `cy-log` module (part of connectivity-utilities). See the [connectivity-utilities Reference Manual](https://Infineon.github.io/connectivity-utilities/api_reference_manual/html/group__logging__utils.html) for details.

# Industry Standards and Compliance

Communication Standards:

- RFC 6455 (The WebSocket Protocol)

# Release Notes and Changelog

- [RELEASE.md](./RELEASE.md) - Detailed release notes for all versions

# License

This library is provided under Infineon software license terms. It depends on the [wslay](https://github.com/tatsuhiro-t/wslay) WebSocket protocol implementation and the [secure-sockets](https://github.com/Infineon/secure-sockets) library, which are governed by their respective license terms. You are responsible for reviewing and accepting all applicable third-party license terms.

- [LICENSE](./LICENSE.txt)

# Copyright

(c) 2026, Infineon Technologies AG, or an affiliate of Infineon
Technologies AG.  All rights reserved.
