/*
 * (c) 2026, Infineon Technologies AG, or an affiliate of Infineon
 * Technologies AG. All rights reserved.
 * This software, associated documentation and materials ("Software") is
 * owned by Infineon Technologies AG or one of its affiliates ("Infineon")
 * and is protected by and subject to worldwide patent protection, worldwide
 * copyright laws, and international treaty provisions. Therefore, you may use
 * this Software only as provided in the license agreement accompanying the
 * software package from which you obtained this Software. If no license
 * agreement applies, then any use, reproduction, modification, translation, or
 * compilation of this Software is prohibited without the express written
 * permission of Infineon.
 *
 * Disclaimer: UNLESS OTHERWISE EXPRESSLY AGREED WITH INFINEON, THIS SOFTWARE
 * IS PROVIDED AS-IS, WITH NO WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
 * INCLUDING, BUT NOT LIMITED TO, ALL WARRANTIES OF NON-INFRINGEMENT OF
 * THIRD-PARTY RIGHTS AND IMPLIED WARRANTIES SUCH AS WARRANTIES OF FITNESS FOR A
 * SPECIFIC USE/PURPOSE OR MERCHANTABILITY.
 * Infineon reserves the right to make changes to the Software without notice.
 * You are responsible for properly designing, programming, and testing the
 * functionality and safety of your intended application of the Software, as
 * well as complying with any legal requirements related to its use. Infineon
 * does not guarantee that the Software will be free from intrusion, data theft
 * or loss, or other breaches ("Security Breaches"), and Infineon shall have
 * no liability arising out of any Security Breaches. Unless otherwise
 * explicitly approved by Infineon, the Software may not be used in any
 * application where a failure of the Product or any consequences of the use
 * thereof can reasonably be expected to result in personal injury.
 */

/**
 * @file mtb_websocket.h
 * @brief Comprehensive WebSocket library providing RFC 6455 compliant WebSocket client and server implementations
 *        with full-duplex communication, TLS/SSL security support, and robust connection management capabilities.
 *
 * This header file defines the complete WebSocket API for both client and server operations,
 * including connection establishment, secure data transmission, event handling, and
 * advanced server features like client management and broadcasting.
 */

#ifndef MTB_WEBSOCKET_H_
#define MTB_WEBSOCKET_H_

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include "cy_result_mw.h"
#include "cy_nw_helper.h"

/* WebSocket library configuration defaults */
#include "mtb_websocket_config.h"

/* Network Port layer headers. */
#include "mtb_websocket_network.h"

#include "cy_secure_sockets.h"

#if defined(__cplusplus)
extern "C" {
#endif

/**
 * \defgroup group_c_api C APIs
 * \defgroup websocket_struct Structures and Enumerations
 * @ingroup group_c_api
 * \defgroup websocket_defines Macros
 * @ingroup group_c_api
 * \defgroup websocket_api_functions Functions
 * @ingroup group_c_api
 */

/******************************************************
 *                      Macros
 ******************************************************/


/******************************************************
 *                    Constants
 ******************************************************/
/**
 * @addtogroup websocket_defines
 *
 * WebSocket library preprocessor directives such as results and error codes
 *
 * Cypress middleware APIs return results of type cy_rslt_t and consist of three parts:
 * - module base
 * - type
 * - error code
 *
 * \par Result Format
 *
   \verbatim
              Module base         Type    Library-specific error code
      +-------------------------+------+------------------------------+
      |          0x0200         | 0x2  |           Error Code         |
      +-------------------------+------+------------------------------+
                14 bits          2 bits            16 bits

   See the macro section of this document for library-specific error codes.
   \endverbatim
 *
 * The data structure cy_rslt_t is part of cy_result.h.
 * In ModusToolbox environment, cy_result.h is located in <core-lib/include>.
 *
 * Module base: This base is derived from CY_RSLT_MODULE_MIDDLEWARE_BASE (defined in cy_result.h) and is an offset of CY_RSLT_MODULE_MIDDLEWARE_BASE.
 *              Details of the offset and the middleware base are defined in cy_result_mw.h, which is part of [Github connectivity-utilities] (https://github.com/Infineon/connectivity-utilities).
 *
 * Type: This type is defined in cy_result.h and can be one of CY_RSLT_TYPE_FATAL, CY_RSLT_TYPE_ERROR, CY_RSLT_TYPE_WARNING, or CY_RSLT_TYPE_INFO. WebSocket library error codes are of type CY_RSLT_TYPE_ERROR which is 0x2.
 *
 * Library-specific error codes: These error codes are library-specific and defined in the macro section.
 *
 * Helper macros used for creating library-specific results are provided as part of cy_result.h.
 *
 * \note
 *     The functions defined in this library can return errors other than the error codes listed in this section.
 *     Please decode the error using the information provided above. Based on the module base value, refer the header file of corresponding module to identify the error.
 *
 *  @{
 */

/** WebSocket error code base. */
#define CY_RSLT_WEBSOCKET_ERR_BASE                                      CY_RSLT_CREATE( CY_RSLT_TYPE_ERROR, CY_RSLT_MODULE_WEBSOCKET, 0 )
/** Generic WebSocket API error. */
#define MTB_RSLT_MODULE_WEBSOCKET_ERROR                                 ( CY_RSLT_WEBSOCKET_ERR_BASE + 1 )
/** Invalid argument. */
#define MTB_RSLT_MODULE_WEBSOCKET_BADARG                                ( CY_RSLT_WEBSOCKET_ERR_BASE + 2 )
/** Out of memory. */
#define MTB_RSLT_MODULE_WEBSOCKET_NOMEM                                 ( CY_RSLT_WEBSOCKET_ERR_BASE + 3 )
/** WebSocket library not initialized. */
#define MTB_RSLT_MODULE_WEBSOCKET_NOT_INITIALIZED                       ( CY_RSLT_WEBSOCKET_ERR_BASE + 4 )
/** WebSocket library Create failure. */
#define MTB_RSLT_MODULE_WEBSOCKET_CREATE_FAIL                           ( CY_RSLT_WEBSOCKET_ERR_BASE + 5 )
/** Invalid WebSocket handle. */
#define MTB_RSLT_MODULE_WEBSOCKET_INVALID_HANDLE                        ( CY_RSLT_WEBSOCKET_ERR_BASE + 6 )
/** WebSocket library Connect failure. */
#define MTB_RSLT_MODULE_WEBSOCKET_CONNECT_FAIL                          ( CY_RSLT_WEBSOCKET_ERR_BASE + 7 )
/** WebSocket client not connected. */
#define MTB_RSLT_MODULE_WEBSOCKET_NOT_CONNECTED                         ( CY_RSLT_WEBSOCKET_ERR_BASE + 8 )
/** WebSocket client already connected. */
#define MTB_RSLT_MODULE_WEBSOCKET_ALREADY_CONNECTED                     ( CY_RSLT_WEBSOCKET_ERR_BASE + 9 )
/** WebSocket library Send failure. */
#define MTB_RSLT_MODULE_WEBSOCKET_SEND_FAIL                             ( CY_RSLT_WEBSOCKET_ERR_BASE + 10 )
/** WebSocket handshake failed. */
#define MTB_RSLT_MODULE_WEBSOCKET_HANDSHAKE_FAILED                      ( CY_RSLT_WEBSOCKET_ERR_BASE + 11 )
/** WebSocket library Receive failure. */
#define MTB_RSLT_MODULE_WEBSOCKET_RECEIVE_FAIL                          ( CY_RSLT_WEBSOCKET_ERR_BASE + 12 )
/** WebSocket library Delete failure. */
#define MTB_RSLT_MODULE_WEBSOCKET_DELETE_FAIL                           ( CY_RSLT_WEBSOCKET_ERR_BASE + 13 )
/** WebSocket library Deinitialization failure. */
#define MTB_RSLT_MODULE_WEBSOCKET_DEINIT_FAIL                           ( CY_RSLT_WEBSOCKET_ERR_BASE + 14 )
/** Maximum concurrent clients reached. Server cannot accept additional client connections. */
#define MTB_RSLT_MODULE_WEBSOCKET_NO_CLIENT_SLOT                        ( CY_RSLT_WEBSOCKET_ERR_BASE + 15 )

/**
 * @}
 */

/**
 * @addtogroup websocket_struct
 *
 * WebSocket library data structures and type definitions
 *
 * @{
 */

/******************************************************
 *                   Enumerations
 ******************************************************/

/**
 * WebSocket operational roles defining the endpoint behavior in WebSocket communication.
 * Each WebSocket instance operates either as a client connecting to remote servers
 * or as a server accepting connections from multiple clients.
 */
typedef enum mtb_websocket_role
{
    MTB_WEBSOCKET_CLIENT = 0, /**< Client role: Initiates connections to WebSocket servers and performs client-side operations including handshake negotiation and data exchange. */
    MTB_WEBSOCKET_SERVER = 1  /**< Server role: Listens for incoming client connections, manages multiple concurrent clients, and provides server-side WebSocket functionality. */
} mtb_websocket_role_t;

/** WebSocket event types */
typedef enum mtb_websocket_event_type
{
    MTB_WEBSOCKET_EVENT_CONNECTED           = 0,  /**< (Client only event) Connection successfully established to external server. Indicates successful WebSocket handshake completion and transition to active state. */
    MTB_WEBSOCKET_EVENT_CLOSE               = 1,  /**< (Client only event) Connection gracefully closed by either client or server. Event includes close status code and optional reason string per RFC 6455 specification. */
    MTB_WEBSOCKET_EVENT_MESSAGE             = 2,  /**< Data received from server/clients containing text or binary payload. Message type and length information provided for proper application processing. */
    MTB_WEBSOCKET_EVENT_PING                = 3,  /**< Ping control frame received requiring pong response. Used for connection health monitoring and keep-alive functionality per RFC 6455. */
    MTB_WEBSOCKET_EVENT_PONG                = 4,  /**< Pong control frame received in response to sent ping. Confirms connection health and measures round-trip time for latency monitoring. */
    MTB_WEBSOCKET_EVENT_ERROR               = 5,  /**< Critical error occurred during WebSocket operation including network failures, protocol violations, or resource allocation issues. */
    MTB_WEBSOCKET_EVENT_SERVER_STARTED      = 6,  /**< (server-only event) Server successfully started and actively listening for incoming client connections on specified port and address. */
    MTB_WEBSOCKET_EVENT_CLIENT_ACCEPTED     = 7,  /**< (server-only event) Server accepted new client connection after successful handshake. Provides client handle and connection details for server management. */
    MTB_WEBSOCKET_EVENT_BROADCAST_COMPLETE  = 8, /**< (server-only event) Mass broadcasting operation completed to all or selected clients. Provides success/failure statistics for broadcast reliability monitoring. */
    MTB_WEBSOCKET_EVENT_CLIENT_DISCONNECTED = 9, /**< (server-only event) Existing client disconnected from server. Includes client identification and disconnection reason for cleanup operations. */
    MTB_WEBSOCKET_EVENT_SERVER_STOPPED      = 10, /**< (server-only event) Server stopped listening for new connections and initiated graceful shutdown sequence. Existing connections may remain active. */
    MTB_WEBSOCKET_EVENT_STATE_CHANGE        = 11  /**< WebSocket connection state transitioned between operational phases. Includes previous and new state for comprehensive lifecycle tracking. */
} mtb_websocket_event_type_t;

/** WebSocket connection states */
typedef enum mtb_websocket_state
{
    MTB_WEBSOCKET_STATE_INIT         = 0, /**< Initial state: WebSocket instance created and initialized but not yet engaged in any network operations. All resources allocated and ready for use. */
    MTB_WEBSOCKET_STATE_CONNECTING   = 1, /**< Connection establishment phase: Client actively establishing TCP connection to remote server. Includes DNS resolution, socket creation, and initial connection setup. Server role: Not applicable. */
    MTB_WEBSOCKET_STATE_HANDSHAKE    = 2, /**< WebSocket protocol handshake in progress: HTTP upgrade request/response exchange occurring. Includes Sec-WebSocket-Key validation and protocol negotiation per RFC 6455. */
    MTB_WEBSOCKET_STATE_OPEN         = 3, /**< Active operational state: WebSocket connection fully established and ready for bidirectional data exchange. Corresponds to RFC 6455 OPEN readyState. */
    MTB_WEBSOCKET_STATE_CLOSING      = 4, /**< Graceful closure initiated: Close handshake started with close frame sent, awaiting acknowledgment from peer. Follows RFC 6455 closing handshake procedure. */
    MTB_WEBSOCKET_STATE_CLOSED       = 5, /**< Connection terminated: WebSocket connection fully closed, all resources deallocated, and cleanup completed. Final state in connection lifecycle. */
    MTB_WEBSOCKET_STATE_LISTENING    = 6, /**< Server listening mode: Socket bound to specified address/port and actively listening for incoming client connection requests. Client role: Not applicable. */
    MTB_WEBSOCKET_STATE_ACCEPTING    = 7, /**< Server connection acceptance: Intermediate state while processing incoming client connection, performing handshake validation. Client role: Not applicable. */
    MTB_WEBSOCKET_STATE_ERROR        = 8  /**< Error condition: Connection encountered unrecoverable error due to protocol violations, network failures, or resource constraints. Requires connection reset. */
} mtb_websocket_state_t;

/**
 * WebSocket close status codes as defined in RFC 6455 Section 7.4.
 * These standardized codes provide specific reasons for connection closure,
 * enabling proper error handling and debugging in WebSocket applications.
 */
typedef enum mtb_websocket_status_code
{
    MTB_WEBSOCKET_NORMAL_CLOSURE = 1000,                /**< Normal closure: Connection completed successfully, no errors occurred. Standard graceful termination. */
    MTB_WEBSOCKET_GOING_AWAY = 1001,                    /**< Endpoint going away: Server shutting down or client navigating away. Expected in mobile/web applications. */
    MTB_WEBSOCKET_PROTOCOL_ERROR = 1002,                /**< Protocol error: WebSocket frame format violation or invalid control frame received. */
    MTB_WEBSOCKET_UNSUPPORTED_DATA = 1003,              /**< Unsupported data type: Received data cannot be processed (e.g., text endpoint receiving binary data). */
    MTB_WEBSOCKET_NO_STATUS_RCVD = 1005,                /**< No status received: Close frame received without status code. Reserved value, not sent on wire. */
    MTB_WEBSOCKET_ABNORMAL_CLOSURE = 1006,              /**< Abnormal closure: Connection lost without proper close handshake. Network failure or abrupt termination. */
    MTB_WEBSOCKET_INVALID_FRAME_PAYLOAD_DATA = 1007,    /**< Invalid payload data: Inconsistent message format (e.g., malformed UTF-8 in text frame). */
    MTB_WEBSOCKET_POLICY_VIOLATION = 1008,              /**< Policy violation: Message violates endpoint policy (e.g., message too large, unsupported format). */
    MTB_WEBSOCKET_MESSAGE_TOO_BIG = 1009,               /**< Message too big: Received message exceeds maximum supported size limits. */
    MTB_WEBSOCKET_MANDATORY_EXT = 1010,                 /**< Mandatory extension: Client expected server to negotiate specific extension but server did not comply. */
    MTB_WEBSOCKET_INTERNAL_SERVER_ERROR = 1011,         /**< Internal server error: Server encountered unexpected condition preventing request fulfillment. */
    MTB_WEBSOCKET_TLS_HANDSHAKE = 1015                  /**< TLS handshake failure: Secure connection establishment failed. Reserved value, not sent on wire. */
} mtb_websocket_status_code_t;

/**
 * WebSocket frame opcodes defining message types as specified in RFC 6455 Section 5.2.
 * These values correspond to the opcode field in WebSocket frame headers,
 * distinguishing between data frames and control frames for proper message handling.
 */
typedef enum mtb_websocket_msg_type
{
    MTB_WEBSOCKET_MSG_CONTINUATION_FRAME = 0x0u,  /**< Continuation frame: Subsequent fragment of a fragmented message. Must follow initial text/binary frame. */
    MTB_WEBSOCKET_MSG_TEXT = 0x1u,                /**< Text frame: UTF-8 encoded text data. Application must validate UTF-8 encoding compliance. */
    MTB_WEBSOCKET_MSG_BINARY = 0x2u,              /**< Binary frame: Raw binary data without encoding restrictions. Arbitrary byte sequences allowed. */
    MTB_WEBSOCKET_MSG_CLOSE = 0x8u,               /**< Close control frame: Initiates connection termination with optional status code and reason. */
    MTB_WEBSOCKET_MSG_PING = 0x9u,                /**< Ping control frame: Connection health check with optional payload (=125 bytes). Requires pong response. */
    MTB_WEBSOCKET_MSG_PONG = 0xau                 /**< Pong control frame: Response to ping frame containing identical payload for connection validation. */
} mtb_websocket_msg_type_t;

/**
 * Represents the RootCA verification mode for WebSocket client socket connection.
 */
typedef enum mtb_websocket_rootca_verify_mode
{
    MTB_WEBSOCKET_ROOTCA_VERIFY_REQUIRED = 0,           /**< Peer RootCA verification to be done during TLS handshake. Handshake is aborted if verification fails. This mode is a default verify mode for client sockets. */
    MTB_WEBSOCKET_ROOTCA_VERIFY_NONE = 1,               /**< Skip Peer RootCA verification during TLS handshake. */
    MTB_WEBSOCKET_ROOTCA_VERIFY_OPTIONAL = 2            /**< Peer RootCA verification to be done during TLS handshake. Even if the RootCA verification fails, continue with the TLS handshake. */
} mtb_websocket_rootca_verify_mode_t;

/**
 * Represents the memory location for reading certificates and key during TLS connection.
 */
typedef enum mtb_websocket_cert_key_location
{
#ifdef CY_SECURE_SOCKETS_PKCS_SUPPORT
    MTB_WEBSOCKET_CERT_KEY_LOCATION_SECURE_STORAGE = 0, /**< Read certificates and key from secured element (default location for PKCS flow). */
    MTB_WEBSOCKET_CERT_KEY_LOCATION_RAM            = 1  /**< Read certificates and key from the given buffer. */
#else
    MTB_WEBSOCKET_CERT_KEY_LOCATION_RAM            = 0  /**< Read certificates and key from the given buffer (default location for Non PKCS flow). */
#endif
} mtb_websocket_cert_key_location_t;

/**
 * @}
 */

/******************************************************
 *                 Type Definitions
 ******************************************************/
/**
 * @var mtb_websocket_t
 * Handle to WebSocket instance
 */
typedef void * mtb_websocket_t;

/******************************************************
 *                    Structures
 ******************************************************/
 /**
 * @addtogroup websocket_struct
 *
 * WebSocket library data structures and type definitions
 *
 * @{
 */

/** Server connection information */
typedef struct mtb_websocket_server_info
{
    const char                   *hostname;      /**< Server hostname or IP address (null-terminated string). Must remain valid throughout WebSocket object lifetime for connection establishment and potential reconnection scenarios. */
    uint16_t                     hostname_len;   /**< Length of hostname string in bytes, excluding null terminator. Used for efficient string operations and memory validation. */
    uint16_t                     port;           /**< Server port number in host byte order (1-65535). Common WebSocket ports: 80 (HTTP), 443 (HTTPS), or custom application ports. */
} mtb_websocket_server_info_t;

/** Socket address for server binding or client connection */
typedef struct mtb_websocket_sockaddr
{
    uint16_t                  port;       /**< Port number in host byte order. */
    cy_socket_ip_address_t    ip_address; /**< IP address (IPv4 or IPv6). */
} mtb_websocket_sockaddr_t;

/**
 * Comprehensive TLS/SSL security credentials for establishing secure WebSocket connections.
 * Contains all necessary cryptographic materials including certificates, keys, and protocol parameters
 * for both client authentication and server verification in secure communication scenarios.
 */
typedef struct mtb_websocket_ssl_credentials
{
    const char *alpnprotos;                      /**< Application-Layer Protocol Negotiation (ALPN) protocol list in wire format. Set to NULL to disable ALPN. Used for HTTP/2 over WebSocket or custom protocol negotiation. */
    size_t      alpnprotoslen;                   /**< Length of ALPN protocols array in bytes. Must match alpnprotos buffer size for proper protocol negotiation. */

    /**
     * @note All string fields must be NULL-terminated as required by secure sockets API.
     *       Application must maintain memory for sni_host_name, root_ca, certificate, and private_key
     *       throughout WebSocket object lifetime to prevent use-after-free vulnerabilities.
     */
    const char                        *sni_host_name;           /**< Server Name Indication (SNI) hostname for TLS handshake. Set to NULL to disable SNI. Essential for virtual hosting and certificate selection. */
    size_t                             sni_host_name_size;      /**< Size of SNI hostname buffer in bytes, including null terminator. Used for buffer validation and memory safety. */
    const char                        *root_ca;                 /**< PEM-formatted trusted Certificate Authority (CA) certificate chain for server verification. Must include complete certificate chain for proper validation. */
    size_t                             root_ca_size;            /**< Size of Root CA certificate buffer in bytes. Used for certificate parsing and validation operations. */
    mtb_websocket_rootca_verify_mode_t    root_ca_verify_mode;     /**< Root CA verification behavior: required (default), optional, or disabled. Controls TLS handshake failure handling for untrusted certificates. */
    mtb_websocket_cert_key_location_t     root_ca_location;        /**< Storage location for Root CA certificate: secure element or RAM buffer. Affects certificate access method and security level. */
    const char                        *certificate;             /**< PEM-formatted certificate for mutual TLS authentication. Required for servers demanding client certificate validation. */
    size_t                             certificate_size;        /**< Size of certificate buffer in bytes. Used for certificate parsing and transmission during TLS handshake. */
    const char                        *private_key;             /**< PEM-formatted private key corresponding to client certificate. Must match certificate public key for successful authentication. */
    size_t                             private_key_size;        /**< Size of private key buffer in bytes. Critical for cryptographic operations and signature generation. */
    mtb_websocket_cert_key_location_t     cert_key_location;       /**< Storage location for certificate and private key: secure element or RAM buffer. Determines key access security and performance characteristics. */
} mtb_websocket_ssl_credentials_t;

/**
 * Comprehensive client connection information maintained by WebSocket server
 * for tracking and managing individual client sessions. Provides detailed metrics,
 * connection state, and network information for server administration and monitoring.
 */
typedef struct mtb_websocket_client_info
{
    mtb_websocket_t                     client_handle;         /**< Unique handle identifier for the client WebSocket connection instance. Used for targeted operations and client identification. */
    uint8_t                             client_id;             /**< Numeric slot index assigned by server when client is added. Unique among active clients, reused when slots are freed. */
    mtb_websocket_sockaddr_t            client_address;        /**< Complete network address information (IP address, port, address family) of the connected client for network identification and logging. */
    uint32_t                            connect_time;          /**< Connection establishment timestamp in system ticks or seconds since epoch. Used for connection duration calculation and timeout management. */
    uint32_t                            messages_sent;         /**< Total count of messages transmitted to this specific client. Includes all message types for comprehensive communication tracking. */
    uint32_t                            messages_received;     /**< Total count of messages received from this specific client. Essential for bidirectional communication monitoring and client activity assessment. */
    uint64_t                            bytes_sent;            /**< Cumulative number of payload bytes transmitted to client, excluding WebSocket protocol overhead. Critical for bandwidth monitoring and billing. */
    uint64_t                            bytes_received;        /**< Cumulative number of payload bytes received from client, excluding protocol frames. Important for data transfer analysis and capacity planning. */
    mtb_websocket_state_t               client_state;          /**< Current operational state of client connection (OPEN, CLOSING, CLOSED, etc.). Reflects real-time connection status for management decisions. */
    bool                                is_active;             /**< Boolean flag indicating whether client connection slot is currently active and allocated. Used for resource management and client enumeration. */
} mtb_websocket_client_info_t;

/**
 * Comprehensive WebSocket event information structure containing detailed context
 * for all WebSocket operations and state transitions. Provides type-safe event data
 * through discriminated union pattern enabling precise event handling in applications.
 */
typedef struct mtb_websocket_event
{
    mtb_websocket_event_type_t type;         /**< Event classification determining which union member contains valid data. Applications must check this field before accessing union members. */
    union
    {
        struct
        {
            mtb_websocket_t client_handle;   /**< Handle to connected client WebSocket instance. Valid only for server-side events, enables client-specific operations. */
            uint8_t client_id;               /**< Numeric identifier assigned by server for efficient client tracking and management. Unique within server instance lifetime. */
            uint8_t *data;                   /**< Pointer to received message payload data. Memory owned by WebSocket library, must be copied if persistence required beyond callback scope. */
            size_t length;                   /**< Length of message payload in bytes. Zero-length messages are valid per RFC 6455 specification. */
            mtb_websocket_msg_type_t msg_type; /**< WebSocket frame type (text, binary, continuation) determining payload interpretation and processing requirements. */
        } message;                           /**< Message reception event data for MESSAGE and CLIENT_MESSAGE events. Contains complete payload information. */

        struct
        {
            mtb_websocket_t client_handle;   /**< Handle to disconnected client WebSocket instance. Valid only for server-side events, enables client-specific operations. */
            uint8_t client_id;               /**< Numeric identifier assigned by server for efficient client tracking and management. Unique within server instance lifetime. */
            mtb_websocket_status_code_t code; /**< RFC 6455 compliant close status code indicating specific termination reason (1000-4999 range). */
            const char *reason;               /**< Optional human-readable close reason string. May be NULL if no reason provided. UTF-8 encoded per specification. */
            size_t reason_length;            /**< Length of reason string in bytes, zero if reason is NULL. Maximum 125 bytes per RFC 6455 close frame specification. */
        } close;                             /**< Connection termination event data providing detailed closure information for proper cleanup and user notification. */

        struct
        {
            cy_rslt_t error_code;            /**< Specific error code identifying the failure type and category. Can be WebSocket-specific or underlying network layer error. */
            const char *description;         /**< Human-readable error description string for logging and debugging. May be NULL if no description available. */
        } error;                             /**< Error condition event data providing comprehensive failure information for diagnostics and recovery procedures. */

        struct
        {
            mtb_websocket_t client_handle;   /**< Handle to connected/disconnected client WebSocket instance. Valid only for server-side events, enables client-specific operations. */
            uint8_t client_id;               /**< Numeric identifier assigned by server for efficient client tracking and management. Unique within server instance lifetime. */
        } client_connection;                 /**< Client connection state change event data for CLIENT_CONNECTED and CLIENT_DISCONNECTED events in server applications. */

        struct
        {
            uint8_t *data;                   /**< Optional ping/pong frame application data payload. May be NULL for frames without application data. */
            size_t length;                   /**< Payload length in bytes (0-125 bytes maximum per RFC 6455 control frame limitations). Zero indicates no application data. */
        } ping_pong;                         /**< Control frame event data for PING and PONG events, enabling connection health monitoring and application-specific keepalive logic. */

        struct
        {
            mtb_websocket_state_t old_state; /**< Previous connection state before transition occurred. Useful for state transition validation and logging. */
            mtb_websocket_state_t new_state; /**< Current connection state after successful transition. Represents the active operational phase. */
        } state_change;                      /**< Connection state transition event data providing complete context for STATE_CHANGE events and connection lifecycle management. */
    };
} mtb_websocket_event_t;

/**
 * @}
 */

/******************************************************
 *               Function Declarations
 ******************************************************/

/**
 *
 * @addtogroup websocket_api_functions
 *
 * C APIs provided by the WebSocket library.
 * All library API functions except mtb_websocket_init and mtb_websocket_deinit are thread safe.
 *
 * @{
 */

/**
 * WebSocket event callback function for processing connection lifecycle events, messages, and errors.
 *
 * \warning Do NOT call WebSocket library API functions from within this callback to avoid deadlocks.
 *
 * \note Event data pointers are valid only during callback execution. Copy data for persistence.
 *
 * @param websocket_handle [in]  : WebSocket instance handle
 * @param event [in]             : Event information structure
 * @param user_data [in]         : User context pointer
 * @return cy_rslt_t             : CY_RSLT_SUCCESS on success
 */
typedef cy_rslt_t ( *mtb_websocket_callback_t )( mtb_websocket_t websocket_handle, const mtb_websocket_event_t *event, void *user_data );

/**
 * Initializes WebSocket library and network stack resources.
 *
 * \warning Must be called exactly once before using any WebSocket functions. Not thread-safe.
 *
 * @return cy_rslt_t : CY_RSLT_SUCCESS on success; MTB_RSLT_MODULE_WEBSOCKET_NOMEM if insufficient memory.
 */
cy_rslt_t mtb_websocket_init( void );

/**
 * Creates a WebSocket server instance for accepting client connections.
 *
 * @param security [in]          : TLS/SSL credentials or NULL for non-secure connections
 * @param websocket_handle [out] : Pointer to store server handle
 * @return cy_rslt_t : CY_RSLT_SUCCESS on success; error code otherwise
 */
cy_rslt_t mtb_websocket_create_server( mtb_websocket_ssl_credentials_t *security,
                                      mtb_websocket_t *websocket_handle );

/**
 * Creates a WebSocket client instance for server connections.
 *
 * @param security [in]          : TLS/SSL credentials or NULL for non-secure connections
 * @param websocket_handle [out] : Pointer to store client handle
 * @return cy_rslt_t : CY_RSLT_SUCCESS on success; error code otherwise
 */
cy_rslt_t mtb_websocket_create_client( mtb_websocket_ssl_credentials_t *security,
                                      mtb_websocket_t *websocket_handle );

/**
 * Establishes a WebSocket connection to remote server.
 *
 * @param websocket_handle [in]   : WebSocket client handle
 * @param connect_info [in]       : Server connection details (hostname, port)
 * @return cy_rslt_t : CY_RSLT_SUCCESS on success; connection fails on error
 */
cy_rslt_t mtb_websocket_connect( mtb_websocket_t websocket_handle, mtb_websocket_server_info_t *connect_info );

/**
 * Starts WebSocket server listening on specified address and port.
 *
 * @param websocket_handle [in]   : WebSocket server handle
 * @param address [in]            : Socket address (IP and port)
 * @param address_length [in]     : Size of address structure
 * @param max_conn [in]           : Maximum concurrent clients
 * @return cy_rslt_t : CY_RSLT_SUCCESS on success
 */
cy_rslt_t mtb_websocket_server_start( mtb_websocket_t websocket_handle, mtb_websocket_sockaddr_t *address, uint32_t address_length, uint8_t max_conn );

/**
 * Stops the WebServer server.
 *
 * @param websocket_handle [in]   : WebSocket handle created using \ref mtb_websocket_create.
 *
 * @return cy_rslt_t         : CY_RSLT_SUCCESS on success; error codes in @ref websocket_defines otherwise.
 */
cy_rslt_t mtb_websocket_server_stop( mtb_websocket_t websocket_handle );

/**
 * Registers an event callback for the given WebSocket handle.
 *
 * @param websocket_handle [in]    : WebSocket handle created using \ref mtb_websocket_create.
 * @param event_callback [in] : Application callback function which needs to be called on arrival of WebSocket incoming publish packets and network disconnection notification from network layer.
 * @param user_data [in]      : Pointer to user data to be passed in the event callback.
 *
 * @return cy_rslt_t          : CY_RSLT_SUCCESS on success; error codes in @ref websocket_defines otherwise.
 */
cy_rslt_t mtb_websocket_register_event_callback( mtb_websocket_t websocket_handle,
                                                mtb_websocket_callback_t event_callback,
                                                void *user_data );

/**
 * Deregisters an event callback for the given WebSocket handle which was previously registered using \ref mtb_websocket_register_event_callback API.
 *
 * This API is supported in multi-core environment and can be invoked as a virtual API from the secondary core application.
 *
 * @param websocket_handle [in]    : WebSocket handle created using \ref mtb_websocket_create.
 * @param event_callback [in] : Callback function which needs to be deregistered.
 *
 * @return cy_rslt_t          : CY_RSLT_SUCCESS on success; error codes in @ref websocket_defines otherwise.
 */
cy_rslt_t mtb_websocket_deregister_event_callback( mtb_websocket_t websocket_handle,
                                                  mtb_websocket_callback_t event_callback );

/**
 * Transmits WebSocket message (text, binary, or ping) through the connection.
 *
 * This unified send function handles all supported message types based on the msg_type parameter:
 *  - MTB_WEBSOCKET_MSG_TEXT: UTF-8 encoded text data (payload required, max MTB_WEBSOCKET_MAX_FRAME_SIZE)
 *  - MTB_WEBSOCKET_MSG_BINARY: Raw binary data (payload required, max MTB_WEBSOCKET_MAX_FRAME_SIZE)
 *  - MTB_WEBSOCKET_MSG_PING: Connection health check (payload optional, max 125 bytes per RFC 6455)
 *
 * \note Other message types (CONTINUATION, CLOSE, PONG) are not supported and will return error.
 * \note Text messages should be valid UTF-8 encoded. Binary messages have no encoding restrictions.
 * \note PING frames are used for keep-alive; peer responds with PONG containing same payload.
 *
 * @param websocket_handle [in] : WebSocket connection handle
 * @param msg_type [in]         : Message type (TEXT, BINARY, or PING)
 * @param buf [in]              : Message payload buffer (required for TEXT/BINARY, optional for PING)
 * @param size [in]             : Payload size in bytes (0 allowed for PING, otherwise must be > 0)
 * @return cy_rslt_t : CY_RSLT_SUCCESS on success; MTB_RSLT_MODULE_WEBSOCKET_BADARG for invalid msg_type
 */
cy_rslt_t mtb_websocket_send( mtb_websocket_t websocket_handle, mtb_websocket_msg_type_t msg_type, const void *buf, size_t size );

/**
 * Gracefully disconnects from connected WebSocket server.
 *
 * @param websocket_handle [in] : WebSocket client handle
 * @return cy_rslt_t : CY_RSLT_SUCCESS on success
 */
cy_rslt_t mtb_websocket_disconnect( mtb_websocket_t websocket_handle );

/**
 * Destroys WebSocket instance and releases all resources.
 *
 * \warning Disconnect/stop before deletion. Handle becomes invalid after return.
 *
 * @param websocket_handle [in] : WebSocket handle to delete
 * @return cy_rslt_t : CY_RSLT_SUCCESS on success
 */
cy_rslt_t mtb_websocket_delete( mtb_websocket_t websocket_handle );

/**
 * One-time deinitialization function for network sockets implementation.
 * It should be called after destroying all network socket connections.
 *
 * This API is supported in multi-core environment and can be invoked on the secondary core application
 * to clean up the WebSocket virtual-only stack implementation. It should be called when the WebSocket virtual
 * APIs are no longer needed.
 *
 * \note \ref mtb_websocket_init and \ref mtb_websocket_deinit API functions are not thread-safe. The caller
 *       must ensure that these two API functions are not invoked simultaneously from different threads.
 *
 * @return cy_rslt_t         : CY_RSLT_SUCCESS on success; error codes in @ref websocket_defines otherwise.
 */
cy_rslt_t mtb_websocket_deinit( void );

/**
 * This API will return the WebSocket connection status.
 *
 * @param websocket_handle [in]   : WebSocket handle created using \ref mtb_websocket_create.
 * @param is_connected [out] : WebSocket connection status. true if connected.
 *
 * @return cy_rslt_t         : CY_RSLT_SUCCESS on success; error codes in @ref websocket_defines otherwise.
 */
cy_rslt_t mtb_websocket_connection_status( mtb_websocket_t websocket_handle, bool *is_connected );

/**
 * This API will return the WebSocket role.
 *
 * @param websocket_handle [in]   : WebSocket handle created using \ref mtb_websocket_create.
 * @param role [out] : WebSocket role for the given WebSocket handle.
 *
 * @return cy_rslt_t         : CY_RSLT_SUCCESS on success; error codes in @ref websocket_defines otherwise.
 */
cy_rslt_t mtb_websocket_get_role( mtb_websocket_t websocket_handle, mtb_websocket_role_t *role );

/**
 * Returns the number of clients connected to WebSocket server.
 *
 * @param websocket_handle [in]   : WebSocket handle created using \ref mtb_websocket_create.
 * @param num_of_clients [out]    : Number of clients.
 *
 * @return cy_rslt_t         : CY_RSLT_SUCCESS on success; error codes in @ref websocket_defines otherwise.
 */
cy_rslt_t mtb_websocket_get_number_of_clients( mtb_websocket_t websocket_handle, uint8_t *num_of_clients);

/**
 * Returns the port a WebSocket is connected or listens to.
 *
 * @param websocket_handle [in]   : WebSocket handle created using \ref mtb_websocket_create.
 * @param port [out]              : Port number.
 *
 * @return cy_rslt_t         : CY_RSLT_SUCCESS on success; error codes in @ref websocket_defines otherwise.
 */
cy_rslt_t mtb_websocket_get_port(mtb_websocket_t websocket_handle, uint32_t *port );

/**
 * Gets the list of connected clients for a WebSocket server.
 *
 * @param server_handle [in]     : WebSocket server handle.
 * @param client_list [out]      : Array to store connected client handles.
 * @param count [in/out]         : Input: Maximum number of clients to retrieve. Output: Actual number of clients retrieved.
 *
 * @return cy_rslt_t             : CY_RSLT_SUCCESS on success; error codes in @ref websocket_defines otherwise.
 */
cy_rslt_t mtb_websocket_get_connected_clients(mtb_websocket_t server_handle, mtb_websocket_t *client_list, uint8_t *count);

/**
 * Disconnects a specific client from the WebSocket server.
 *
 * @param server_handle [in]     : WebSocket server handle.
 * @param client_handle [in]     : Handle of the client to disconnect.
 *
 * @return cy_rslt_t             : CY_RSLT_SUCCESS on success; error codes in @ref websocket_defines otherwise.
 */
cy_rslt_t mtb_websocket_disconnect_client(mtb_websocket_t server_handle, mtb_websocket_t client_handle);

/**
 * Gets information about a specific connected client.
 *
 * @param server_handle [in]     : WebSocket server handle.
 * @param client_handle [in]     : Handle of the client.
 * @param info [out]             : Pointer to store client information.
 *
 * @return cy_rslt_t             : CY_RSLT_SUCCESS on success; error codes in @ref websocket_defines otherwise.
 */
cy_rslt_t mtb_websocket_get_client_info(mtb_websocket_t server_handle, mtb_websocket_t client_handle, mtb_websocket_client_info_t *info);

/**
 * Gets the network address of a specific connected client.
 *
 * @param server_handle [in]     : WebSocket server handle.
 * @param client_handle [in]     : Handle of the client.
 * @param address [out]          : Pointer to store client address.
 *
 * @return cy_rslt_t             : CY_RSLT_SUCCESS on success; error codes in @ref websocket_defines otherwise.
 */
cy_rslt_t mtb_websocket_get_client_address(mtb_websocket_t server_handle, mtb_websocket_t client_handle, mtb_websocket_sockaddr_t *address);

/******************************************************
 *          Server Broadcasting APIs
 ******************************************************/

/**
 * Broadcasts identical message data to all currently connected clients on the WebSocket server.
 *
 * \note Broadcast efficiency and performance:
 *    - Single message buffer used for all clients, minimizing memory usage
 *    - Only clients in OPEN state receive broadcast messages
 *    - Clients in CLOSING or CLOSED states are automatically skipped
 *    - BROADCAST_COMPLETE event generated after all transmission attempts
 *    - Individual client transmission failures reported through client-specific events
 *
 * \warning Server resource and scalability considerations:
 *    - Large client counts may impact broadcast completion time
 *    - Message size affects memory usage and network bandwidth requirements
 *    - Consider throttling or prioritization for high-frequency broadcasts
 *    - Network congestion may delay message delivery to some clients
 *
 * @param server_handle [in]     : WebSocket server handle with active client connections.
 *                                 Must be in LISTENING state with at least one connected client.
 *                                 Server manages client enumeration and message routing automatically.
 *
 * @param msg_type [in]          : Type of the message to broadcast.
 * @param buf [in]               : Message data buffer containing identical payload for all clients.
 *                                 Buffer contents copied during broadcast; safe to reuse after function returns.
 *                                 Data format should be compatible with all target client implementations.
 *
 * @param size [in]              : Size of message data in bytes (0 to maximum message size limit).
 *                                 Zero-length broadcasts are valid for signaling or synchronization purposes.
 *                                 Large messages may impact broadcast performance and memory usage.
 *
 * @return cy_rslt_t             : CY_RSLT_SUCCESS on success; error codes in @ref websocket_defines otherwise.
 */
cy_rslt_t mtb_websocket_broadcast_to_all(mtb_websocket_t server_handle, mtb_websocket_msg_type_t msg_type, const void *buf, size_t size);

/**
 * Broadcasts a message to a specific group of connected clients.
 *
 * @param server_handle [in]     : WebSocket server handle.
 * @param client_list [in]       : Array of client handles to broadcast to.
 * @param count [in]             : Number of clients in the list.
 * @param msg_type [in]          : Type of the message to broadcast.
 * @param buf [in]               : Buffer containing the data to broadcast.
 * @param size [in]              : Size of the data buffer.
 *
 * @return cy_rslt_t             : CY_RSLT_SUCCESS on success; error codes in @ref websocket_defines otherwise.
 */
cy_rslt_t mtb_websocket_broadcast_to_group(mtb_websocket_t server_handle, mtb_websocket_t *client_list, uint8_t count, mtb_websocket_msg_type_t msg_type, const void *buf, size_t size);

/******************************************************
 *          Client-Specific Operations APIs
 ******************************************************/

/**
 * Sends a message to a specific client connected to the WebSocket server.
 *
 * @param client_handle [in]     : Handle of the client to send data to.
 * @param msg_type [in]          : Type of the message
 * @param buf [in]               : Buffer containing the data to send.
 * @param size [in]              : Size of the data buffer.
 *
 * @return cy_rslt_t             : CY_RSLT_SUCCESS on success; error codes in @ref websocket_defines otherwise.
 */
cy_rslt_t mtb_websocket_send_to_client(mtb_websocket_t client_handle, mtb_websocket_msg_type_t msg_type, const void *buf, size_t size);

/**
 * @}
 */

#if defined(__cplusplus)
}
#endif

#endif // MTB_WEBSOCKET_H_
