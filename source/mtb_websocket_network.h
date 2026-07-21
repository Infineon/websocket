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

/** @file mtb_websocket_network.c
 *  Implements WebSocket library network utility APIs to perform socket CONNECT, DISCONNET, SEND, and RECEIVE.
 */

#ifndef MTB_WEBSOCKET_NETWORK_H_
#define MTB_WEBSOCKET_NETWORK_H_

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>

/* WebSocket library configuration defaults */
#include "mtb_websocket_config.h"

#include "cy_secure_sockets.h"
#include "cy_tls.h"

/**
 * WebSocket network event callback function.
 *
 * @param user_data [in]    : User data passed by the caller.
 *
 * @return                  : void
 */
typedef void ( *mtb_websocket_nw_event_callback_t )( void *user_data );

/**
 * Contains the WebSocket network event callback information structure.
 */
typedef struct mtb_websocket_nw_callback
{
    mtb_websocket_nw_event_callback_t     cbf;         /**< Pointer to the callback function. */
    void                            *user_data;  /**< User data to be returned when the callback function is invoked. */
} mtb_websocket_nw_callback_t;

/**
 * Represents the server information.
 */
typedef struct mtb_websocket_nw_server_info
{
    const char *host_name;                       /**< Server host name. Must be NULL-terminated. */
    uint16_t    port;                            /**< Server port in host-order. */
} mtb_websocket_nw_server_info_t;

/**
 * Network context structure containing socket information.
 */
typedef struct mtb_websocket_nw_context
{
    cy_socket_t           handle;                /**< Socket Handle. */
    cy_socket_sockaddr_t  address;               /**< Socket Address. */
    void                 *tls_identity;          /**< TLS Socket Identity. */
    mtb_websocket_nw_callback_t disconnect_info;       /**< Disconnect callback function and user data. */
    mtb_websocket_nw_callback_t receive_info;          /**< Callback information for data receive */
    bool                  is_rootca_loaded;      /**< Status to track whether Root CA is loaded. */
    bool                  is_secured;            /**< Flag indicating if connection uses SSL/TLS. */
} mtb_websocket_nw_context_t;

/**
 * Represents the RootCA verification mode for MQTT/HTTP client socket connection.
 */
typedef enum mtb_websocket_nw_rootca_verify_mode
{
    MTB_WEBSOCKET_NW_ROOTCA_VERIFY_REQUIRED = 0,           /**< Peer RootCA verification to be done during TLS handshake. Handshake is aborted if verification fails. This mode is a default verify mode for client sockets. */
    MTB_WEBSOCKET_NW_ROOTCA_VERIFY_NONE = 1,               /**< Skip Peer RootCA verification during TLS handshake. */
    MTB_WEBSOCKET_NW_ROOTCA_VERIFY_OPTIONAL = 2            /**< Peer RootCA verification to be done during TLS handshake. Even if the RootCA verification fails, continue with the TLS handshake. */
} mtb_websocket_nw_rootca_verify_mode_t;

/**
 * Represents the memory location for reading certificates and key during TLS connection.
 */
typedef enum mtb_websocket_nw_cert_key_location
{
#ifdef CY_SECURE_SOCKETS_PKCS_SUPPORT
    MTB_WEBSOCKET_NW_CERT_KEY_LOCATION_SECURE_STORAGE = 0, /**< Read certificates and key from secured element (default location for PKCS flow). */
    MTB_WEBSOCKET_NW_CERT_KEY_LOCATION_RAM            = 1  /**< Read certificates and key from the given buffer. */
#else
    MTB_WEBSOCKET_NW_CERT_KEY_LOCATION_RAM            = 0  /**< Read certificates and key from the given buffer (default location for Non PKCS flow). */
#endif
} mtb_websocket_nw_cert_key_location_t;

/**
 * Contains the credentials to establish a TLS connection.
 */
typedef struct mtb_websocket_nw_ssl_credentials
{
    const char *alpnprotos;                      /**< An array of ALPN protocols. Set to NULL to disable ALPN. */
    size_t      alpnprotoslen;                   /**< Length of the ALPN protocols array. */

    /**
     * @note These strings must be NULL-terminated because the secure sockets API requires them to be.
     *       Memory allocated for sni_host_name, root_ca, certificate, and private_key
     *       should be maintained by the caller until WebSocket object is deleted.
     */
    const char                        *sni_host_name;           /**< Set a host name to enable SNI. Set to NULL to disable SNI. */
    size_t                             sni_host_name_size;      /**< Size of the SNI host name. */
    const char                        *root_ca;                 /**< String representing a trusted server root certificate. */
    size_t                             root_ca_size;            /**< Size of the Root CA certificate. */
    mtb_websocket_nw_rootca_verify_mode_t    root_ca_verify_mode;     /**< RootCA verification mode for client sockets. */
    mtb_websocket_nw_cert_key_location_t     root_ca_location;        /**< RootCA location for TLS connection. */
    const char                        *certificate;             /**< String representing the certificate. */
    size_t                             certificate_size;        /**< Size of the certificate. */
    const char                        *private_key;             /**< String representing the certificate's private key. */
    size_t                             private_key_size;        /**< Size of the private Key. */
    mtb_websocket_nw_cert_key_location_t     cert_key_location;       /**< Client key and certificate location for TLS connection. */
} mtb_websocket_nw_ssl_credentials_t;

/**
 * Initializes network sockets by calling the secure sockets initialize function.
 *
 * @return cy_rslt_t              : CY_RSLT_SUCCESS on success; secure sockets library error code otherwise.
 */

cy_rslt_t mtb_websocket_network_init( void );

/**
 * De-initializes network sockets by calling the secure sockets deinitialize function.
 *
 * @return cy_rslt_t              : CY_RSLT_SUCCESS on success; secure sockets library error code otherwise.
 */
cy_rslt_t mtb_websocket_network_deinit( void );

/**
 * Creates network socket needed to establish TCP/TLS session using the secure sockets API.
 *
 * @note This API and mtb_websocket_network_connect API should always be called together. The secure sockets lwIP port layer has a limitation that it will delete the connection instance created in mtb_websocket_network_create() as part of mtb_websocket_network_disconnect().
 *
 * @param network_context [in]        : Client network context.
 * @param server_info [in]            : Server connection info. Can be NULL for server sockets.
 * @param ssl_credentials [in]        : Credentials for the TLS connection.
 * @param discon_cb [in]              : Socket disconnect callback function.
 * @param receive_cb [in]             : Socket data receive callback function.
 * @param is_server [in]             : True for server sockets, false for client sockets.
 *
 * @return cy_rslt_t                  : CY_RSLT_SUCCESS on success; secure sockets library error code otherwise.
 */
cy_rslt_t mtb_websocket_network_create( mtb_websocket_nw_context_t *network_context,
                                     const mtb_websocket_nw_server_info_t *server_info,
                                     const mtb_websocket_nw_ssl_credentials_t *ssl_credentials,
                                     mtb_websocket_nw_callback_t *discon_cb,
                                     mtb_websocket_nw_callback_t *receive_cb,
                                     bool is_server );

/**
 * Sets up a TCP/TLS connection using the secure sockets API.
 *
 * @note
 *   1. This API should be called in pair with cy_awsport_network_create() API. The secure sockets lwIP port layer has a limitation that it will delete the connection instance created in cy_awsport_network_create() as part of the cy_awsport_network_disconnect() API. Therefore, cy_awsport_network_create() should be called before this API in pair.
 *   2. A timeout of 0 means infinite timeout.
 *
 * @param network_context [in]      : Client network context.
 * @param send_timeout [in]         : Timeout in milliseconds for transport send.
 * @param recv_timeout [in]         : Timeout in milliseconds for transport recv.
 *
 * @return cy_rslt_t                : CY_RSLT_SUCCESS on success; secure sockets library error code otherwise.
 */
cy_rslt_t mtb_websocket_network_connect( mtb_websocket_nw_context_t *network_context,
                                      uint32_t send_timeout,
                                      uint32_t recv_timeout );

/**
 * Disconnects a socket connection using the secure sockets API.
 *
 * @note lwIP has a limitation: when disconnect is called, it will clear the netconn instance created and it will not allow any operation on that instance. Therefore, after disconnect, the connect API cannot be called directly. In addition, the secure socket must free its resources. Due to this lwIP limitation, this API and cy_awsport_network_delete() must be called for every disconnect.
 *
 * @param network_context [in]       : Client network context.
 *
 * @return cy_rslt_t                 : CY_RSLT_SUCCESS on success; secure sockets library error code otherwise.
 */
cy_rslt_t mtb_websocket_network_disconnect( mtb_websocket_nw_context_t *network_context );

/**
 * Cleans up the context of secure socket connections using the secure sockets API.
 *
 * @note This API must be called after cy_awsport_network_disconnect() because of the secure sockets lwIP port layer limitation.
 *
 * @param network_context [in]       : Client network context.
 *
 * @return cy_rslt_t                 : CY_RSLT_SUCCESS on success; secure sockets library error code otherwise.
 */
cy_rslt_t mtb_websocket_network_delete( mtb_websocket_nw_context_t *network_context );

/**
 * Receives the data over an established TCP/TLS session using the secure sockets API.
 *
 * This can be used as the transport-interface receive function for receiving data from the network.
 *
 * @param network_context [in]    : Client network context.
 * @param buffer [in, out]        : Buffer to receive the network data.
 * @param buffer_size [in]        : Size of the buffer to receive the data from the network.
 *
 * @return int32_t                : Number of bytes received if successful;
 *                                  Value (0) on receive timeout;
 *                                  Negative value (-1) on error.
 */
int32_t mtb_websocket_network_receive( mtb_websocket_nw_context_t *network_context, void *buffer, size_t buffer_size );

/**
 * Sends data over an established TCP/TLS session using the secure sockets API.
 *
 * This can be used as the transport-interface send function to send data over the network.
 *
 * @param network_context [in]    : Client network context.
 * @param buffer [in]             : Buffer containing the bytes to send over the network stack.
 * @param buffer_size [in]        : Size of the send buffer.
 *
 * @return int32_t                : Number of bytes sent if successful;
 *                                  Value (0) on send timeout;
 *                                  Negative value (-1) on error.
 */

int32_t mtb_websocket_network_send( mtb_websocket_nw_context_t *network_context, const void *buffer, size_t buffer_size );

/**
 * Register receive callback after WebSocket handshake completion.
 * This function should be called after handshake to enable WebSocket frame processing.
 *
 * @param[in] network_context : Pointer to the network context handle.
 * @param[in] receive_cb      : Pointer to the receive callback information.
 *
 * @return cy_rslt_t          : CY_RSLT_SUCCESS on success, error code otherwise.
 */
cy_rslt_t mtb_websocket_network_register_receive_callback( mtb_websocket_nw_context_t *network_context,
                                                         mtb_websocket_nw_callback_t *receive_cb );

/**
 * Deregister receive callback, typically called when WebSocket connection is closed or during cleanup to prevent receiving data on closed connection.
 * This function should be called when WebSocket connection is closed to prevent spurious DATA_RECEIVE events during reconnection, because the disconnect callback (e.g., keepalive timeout) sets state to CLOSED but does NOT deregister the receive callback.
 *
 * @param[in] network_context : Pointer to the network context handle.
 *
 * @return cy_rslt_t          : CY_RSLT_SUCCESS on success, error code otherwise.
 */
cy_rslt_t mtb_websocket_network_deregister_receive_callback( mtb_websocket_nw_context_t *network_context );

#endif // MTB_WEBSOCKET_NETWORK_H_
