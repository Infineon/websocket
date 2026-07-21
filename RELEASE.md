# WebSocket Library

## What's Included?
Refer to the [README.md](./README.md) for a complete description of the WebSocket Library.

## Known Issues
| Problem | Workaround |
| ------- | ---------- |
| WebSocket extensions (compression, per-message-deflate) are not supported | Currently, no workaround is available. Extension support will be added in a future release. |
| Advanced subprotocol negotiation requires manual handling | Applications should handle complex subprotocol selection manually if required. Enhanced subprotocol support will be added in a future release. |
| Maximum frame size is limited to 1MB for memory management | For applications requiring larger frames, consider implementing application-level message fragmentation. |
| PKCS support is not tested on secure platforms. The library has an option to enable PKCS support, which can be used during the TLS connection step, but this configuration is not validated or officially supported. | Use at your own risk; compatibility and security are not guaranteed. |


## Changelog

### v1.0.0
This version of WebSocket library supports :
- WebSocket client and server role support (RFC 6455 compliant).
- Secure (WSS) and non-secure (WS) connections.
- TLS/SSL certificate validation for secure connections.
- Multiple clients can connect to the server at the same time.
- Broadcast and direct messaging to clients.
- Event-driven API: receive events for connection, disconnection, messages, errors, and more.
- Works with FreeRTOS and ThreadX (lwIP and NetXSecure).
- Configurable frame size, timeouts, and connection limits.
- Thread-safe and robust resource cleanup.
- Logging and error reporting for easier debugging.
- Example code and documentation for quick start.

### Supported Software and Tools
This version of the library was validated for compatibility with the following software and tools:

| Software and Tools                                        | Version |
| :---                                                      | :----:  |
| ModusToolbox&trade; Software Environment                  | 3.6     |
| ModusToolbox&trade; Device Configurator                   | 5.50    |
| GCC Compiler                                              | 14.2.1  |
| IAR Compiler                                              | 9.50.2  |
| Arm Compiler 6                                            | 6.22    |
| LLVM compiler                                             | 19.1.5  |
| wslay library                                             | release-1.1.1  |
