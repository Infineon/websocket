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

#include <string.h>
#include "cy_result_mw.h"
#include "cy_log.h"
#include "mtb_websocket_network.h"
#include "mtb_websocket.h"
#include "cy_log.h"

/******************************************************
 *                      Macros
 ******************************************************/
#ifdef ENABLE_WEBSOCKET_LOGS
#define mtb_websocket_log_msg cy_log_msg
#else
#define mtb_websocket_log_msg(a,b,c,...)
#endif

/******************************************************
 *                    Constants
 ******************************************************/

/******************************************************
 *                   Enumerations
 ******************************************************/

/******************************************************
 *                 Type Definitions
 ******************************************************/

/******************************************************
 *                    Structures
 ******************************************************/

/******************************************************
 *               Static Function Declarations
 ******************************************************/

/******************************************************
 *                 Static Variables
 ******************************************************/

/******************************************************
 *               Function Definitions
 ******************************************************/

static cy_rslt_t socket_receive_cb( cy_socket_t socket_handle, void *arg )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;

    mtb_websocket_nw_callback_t *cb = (mtb_websocket_nw_callback_t *)arg;

    if( cb->cbf )
    {
        cb->cbf( cb->user_data );
    }

    return result;
}

cy_rslt_t mtb_websocket_network_init( void )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;

    /* Initialize the secure sockets library. */
    result = cy_socket_init();
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Secure Sockets initialization failed with Error : [0x%X]\n", (unsigned int)result );
        return result;
    }

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Secure Sockets initialization completed\n" );
    return result;
}

cy_rslt_t mtb_websocket_network_deinit( void )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;

    /* DeInitialize the secure sockets library. */
    result = cy_socket_deinit();
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Secure Sockets deinitialization failed with Error : [0x%X]\n", (unsigned int)result );
    }

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Secure Sockets deinitialization completed!\n" );
    return result;
}

cy_rslt_t mtb_websocket_network_create( mtb_websocket_nw_context_t *network_context,
                                     const mtb_websocket_nw_server_info_t *server_info,
                                     const mtb_websocket_nw_ssl_credentials_t *ssl_credentials,
                                     mtb_websocket_nw_callback_t *discon_cb,
                                     mtb_websocket_nw_callback_t *receive_cb,
                                     bool is_server )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;

    /* Flags to track initialization. */
    cy_socket_tls_auth_mode_t authmode = CY_SOCKET_TLS_VERIFY_NONE;
#ifdef CY_SECURE_SOCKETS_PKCS_SUPPORT
    uint8_t cert_location = 0;
#endif
    cy_socket_ip_address_t ip_addr;
    char *ptr;

    if( (network_context == NULL) || (!is_server && server_info == NULL) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid parameter to mtb_websocket_network_create.!\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    memset( &ip_addr, 0x0, sizeof( cy_socket_ip_address_t ) );

    /* Initialize members of the network context. */
    network_context->handle = NULL;
    network_context->is_rootca_loaded = false;
    network_context->tls_identity = NULL;
    network_context->is_secured = (ssl_credentials != NULL);
    memset( &(network_context->address), 0x0, sizeof( cy_socket_sockaddr_t ) );

    if( !is_server )
    {
        result = cy_socket_gethostbyname( server_info->host_name, CY_SOCKET_IP_VER_V4, &ip_addr );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_socket_gethostbyname failed with Error : [0x%X]\n", (unsigned int)result );
            goto exit;
        }

        network_context->address.port = server_info->port;
        memcpy( &(network_context->address.ip_address), &ip_addr, sizeof( cy_socket_ip_address_t ) );

        ptr = (char *) &ip_addr.ip.v4;
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "IP bytes %d %d %d %d \n", *(ptr+0), *(ptr+1), *(ptr+2), *(ptr+3) );
        (void)ptr;
    }

    /* Check for a secured connection. */
    if( ssl_credentials != NULL )
    {
        // For server, create identity first, then load root CA
        // For client, load root CA first, then create identity
        if( is_server )
        {
            // Server: create identity first
            if( (network_context->is_secured)
#if defined (COMPONENT_MBEDTLS) || !defined(CY_SECURE_SOCKETS_PKCS_SUPPORT)
                && (ssl_credentials->private_key != NULL) && (ssl_credentials->private_key_size > 0)
#endif
            )
            {
                result = cy_tls_create_identity( ssl_credentials->certificate, ssl_credentials->certificate_size - 1,
                                                 ssl_credentials->private_key,
                                                 (ssl_credentials->private_key_size > 0) ? (ssl_credentials->private_key_size - 1) : 0,
                                                 &(network_context->tls_identity) );
                if( result != CY_RSLT_SUCCESS )
                {
                    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Server : cy_tls_create_identity failed with Error : [0x%X]\n", (unsigned int)result );
                    goto exit;
                }
                else
                {
                    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Server : cy_tls_create_identity Success\n" );
                }
            }

            // Then load root CA
            if( (ssl_credentials->root_ca != NULL) && (ssl_credentials->root_ca_size > 0) )
            {
                result = cy_tls_load_global_root_ca_certificates( ssl_credentials->root_ca, ssl_credentials->root_ca_size - 1 );
                if( result != CY_RSLT_SUCCESS )
                {
                    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Server : cy_tls_load_global_root_ca_certificates failed with Error : [0x%X]\n", (unsigned int)result );
                    goto exit;
                }
                else
                {
                    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Server : cy_tls_load_global_root_ca_certificates Success\n" );
                }
                network_context->is_rootca_loaded = true;
            }
        }
        else
        {
            // Client: load root CA first
            if( (ssl_credentials->root_ca != NULL) && (ssl_credentials->root_ca_size > 0) )
            {
                result = cy_tls_load_global_root_ca_certificates( ssl_credentials->root_ca, ssl_credentials->root_ca_size - 1 );
                if( result != CY_RSLT_SUCCESS )
                {
                    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_tls_load_global_root_ca_certificates failed with Error : [0x%X]\n", (unsigned int)result );
                    goto exit;
                }
                network_context->is_rootca_loaded = true;
            }

            // Then create identity
            if( (ssl_credentials->certificate != NULL) && (ssl_credentials->certificate_size > 0)
#if defined (COMPONENT_MBEDTLS) || !defined(CY_SECURE_SOCKETS_PKCS_SUPPORT)
                && (ssl_credentials->private_key != NULL) && (ssl_credentials->private_key_size > 0)
#endif
            )
            {
                result = cy_tls_create_identity( ssl_credentials->certificate, ssl_credentials->certificate_size - 1,
                                                 ssl_credentials->private_key,
                                                 (ssl_credentials->private_key_size > 0) ? (ssl_credentials->private_key_size - 1) : 0,
                                                 &(network_context->tls_identity) );
                if( result != CY_RSLT_SUCCESS )
                {
                    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_tls_create_identity failed with Error : [0x%X]\n", (unsigned int)result );
                    goto exit;
                }
            }
        }

        // Set auth mode based on root CA verify mode
        if( network_context->is_rootca_loaded )
        {
            if( ssl_credentials->root_ca_verify_mode == MTB_WEBSOCKET_NW_ROOTCA_VERIFY_REQUIRED )
            {
                authmode = CY_SOCKET_TLS_VERIFY_REQUIRED;
            }
            else if( ssl_credentials->root_ca_verify_mode == MTB_WEBSOCKET_NW_ROOTCA_VERIFY_NONE )
            {
                authmode = CY_SOCKET_TLS_VERIFY_NONE;
            }
            else
            {
                authmode = CY_SOCKET_TLS_VERIFY_OPTIONAL;
            }
        }
#ifdef CY_SECURE_SOCKETS_PKCS_SUPPORT
        else
        {
            if( ssl_credentials->root_ca_verify_mode == MTB_WEBSOCKET_NW_ROOTCA_VERIFY_REQUIRED )
            {
                authmode = CY_SOCKET_TLS_VERIFY_REQUIRED;
            }
            else if( ssl_credentials->root_ca_verify_mode == MTB_WEBSOCKET_NW_ROOTCA_VERIFY_NONE )
            {
                authmode = CY_SOCKET_TLS_VERIFY_NONE;
            }
            else
            {
                authmode = CY_SOCKET_TLS_VERIFY_OPTIONAL;
            }
        }
#endif

        result = cy_socket_create( CY_SOCKET_DOMAIN_AF_INET, CY_SOCKET_TYPE_STREAM,
                                   CY_SOCKET_IPPROTO_TLS, &(network_context->handle) );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Socket create failed with Error : [0x%X]\n", (unsigned int)result );
            goto exit;
        }

        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "cy_socket_create Success\n" );

#ifdef CY_SECURE_SOCKETS_PKCS_SUPPORT
        cert_location = CY_SOCKET_DEVICE_CERT_KEY_SECURE_STORAGE;
        if( network_context->is_rootca_loaded == true )
        {
            cert_location = CY_SOCKET_DEVICE_CERT_KEY_RAM;
        }
        else
        {
            if( ssl_credentials->root_ca_location == MTB_WEBSOCKET_NW_CERT_KEY_LOCATION_RAM )
            {
                cert_location = CY_SOCKET_DEVICE_CERT_KEY_RAM;
            }
        }

        result = cy_socket_setsockopt( network_context->handle, CY_SOCKET_SOL_TLS,
                                       CY_SOCKET_SO_ROOTCA_CERTIFICATE_LOCATION, (const void *)&cert_location,
                                       (uint32_t) sizeof( cert_location ) );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_socket_setsockopt failed with Error : [0x%X]\n", (unsigned int)result );
            goto exit;
        }
#endif

        if( network_context->tls_identity != NULL )
        {
            /* FALSE-POSITIVE:
             * CID: 217093 Wrong sizeof argument
             *     The last argument is expected to be the size of the pointer itself which is 4 bytes; therefore, this is a false positive.
             */
            result = cy_socket_setsockopt( network_context->handle, CY_SOCKET_SOL_TLS,
                                           CY_SOCKET_SO_TLS_IDENTITY, network_context->tls_identity,
                                           (uint32_t) sizeof( network_context->tls_identity ) );
            if( result != CY_RSLT_SUCCESS )
            {
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_socket_setsockopt failed with Error : [0x%X]\n", (unsigned int)result );
                goto exit;
            }
        }

#ifdef CY_SECURE_SOCKETS_PKCS_SUPPORT
        cert_location = CY_SOCKET_DEVICE_CERT_KEY_SECURE_STORAGE;
        if( network_context->tls_identity != NULL )
        {
            cert_location = CY_SOCKET_DEVICE_CERT_KEY_RAM;
        }
        else
        {
            if( ssl_credentials->cert_key_location == MTB_WEBSOCKET_NW_CERT_KEY_LOCATION_RAM )
            {
                cert_location = CY_SOCKET_DEVICE_CERT_KEY_RAM;
            }
        }

        result = cy_socket_setsockopt( network_context->handle, CY_SOCKET_SOL_TLS,
                                       CY_SOCKET_SO_DEVICE_CERT_KEY_LOCATION, (const void *)&cert_location,
                                       (uint32_t) sizeof( cert_location ) );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_socket_setsockopt failed with Error : [0x%X]\n", (unsigned int)result );
            goto exit;
        }
#endif

        result = cy_socket_setsockopt( network_context->handle, CY_SOCKET_SOL_TLS,
                                       CY_SOCKET_SO_TLS_AUTH_MODE, (const void *) &authmode,
                                       (uint32_t) sizeof( authmode ) );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Setting TLS auth mode failed with Error : [0x%X]\n", (unsigned int)result );
            goto exit;
        }

        if( ssl_credentials->sni_host_name != NULL )
        {
            result = cy_socket_setsockopt( network_context->handle, CY_SOCKET_SOL_TLS,
                                           CY_SOCKET_SO_SERVER_NAME_INDICATION, (const void *) ssl_credentials->sni_host_name,
                                           (uint32_t) (ssl_credentials->sni_host_name_size - 1) );
            if( result != CY_RSLT_SUCCESS )
            {
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Setting SNI name failed with Error : [0x%X]\n", (unsigned int)result );
                goto exit;
            }
        }
    }
    else
    {
        result = cy_socket_create( CY_SOCKET_DOMAIN_AF_INET, CY_SOCKET_TYPE_STREAM,
                                   CY_SOCKET_IPPROTO_TCP, &(network_context->handle) );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Socket create failed with Error : [0x%X]\n", (unsigned int)result );
            goto exit;
        }

        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "cy_socket_create Success\n" );
    }

    if( !is_server )
    {
        network_context->address.ip_address.ip.v4 = ip_addr.ip.v4;
        network_context->address.ip_address.version = CY_SOCKET_IP_VER_V4;
        network_context->address.port = server_info->port;
    }

    /* Store the disconnect information for socket connection. */
    if( discon_cb != NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Store the disconnect information for socket handle = %p\n", network_context->handle );
        network_context->disconnect_info.cbf = discon_cb->cbf;
        network_context->disconnect_info.user_data = discon_cb->user_data;
    }

    /* Store the data receive callback information for socket connection. */
    if( receive_cb != NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Store the data receive callback information for socket handle = %p\n", network_context->handle );
        network_context->receive_info.cbf = receive_cb->cbf;
        network_context->receive_info.user_data = receive_cb->user_data;
    }

exit:
    /* Clean up on error. */
    if( result != CY_RSLT_SUCCESS )
    {
        if( network_context->is_rootca_loaded == true )
        {
            cy_tls_release_global_root_ca_certificates();
            network_context->is_rootca_loaded = false;
        }

        if( network_context->tls_identity != NULL )
        {
            cy_tls_delete_identity( network_context->tls_identity );
            network_context->tls_identity = NULL;
        }

        if( network_context->handle != NULL )
        {
            cy_socket_delete( network_context->handle );
            network_context->handle = NULL;
        }
    }
    else
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "(Network connection %p) New network connection established.\n", network_context );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "New network connection handle : %p.\n", network_context->handle );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "New network connection tls_identity : %p.\n", network_context->tls_identity );
    }
    return result;
}

cy_rslt_t mtb_websocket_network_connect( mtb_websocket_nw_context_t *network_context,
                                      uint32_t send_timeout_ms,
                                      uint32_t recv_timeout_ms )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    cy_socket_opt_callback_t socket_callback;

    if( network_context == NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "Invalid parameter to mtb_websocket_network_connect.!\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    result = cy_socket_connect( network_context->handle, &(network_context->address),
                                sizeof( cy_socket_sockaddr_t ) );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_socket_connect failed with Error : [0x%X]\n", (unsigned int)result );
        return result;
    }
    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "cy_socket_connect Success\n" );

    /* Disable Nagle's algorithm for immediate small packet delivery */
    int tcp_nodelay = 1;
    result = cy_socket_setsockopt( network_context->handle, CY_SOCKET_SOL_TCP,
                                   CY_SOCKET_SO_TCP_NODELAY,
                                   &tcp_nodelay, sizeof( tcp_nodelay ) );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to set TCP_NODELAY (continuing anyway): [0x%X]\n", ( unsigned int )result );
    }

    /* Set the receive timeout for socket connection. */
    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Set socket receive timeout for socket handle = %p timeout = %ld\n",
                   network_context->handle, recv_timeout_ms );
    result = cy_socket_setsockopt( network_context->handle, CY_SOCKET_SOL_SOCKET,
                                   CY_SOCKET_SO_RCVTIMEO,
                                   &recv_timeout_ms, sizeof( recv_timeout_ms ) );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Set receive timeout for socket handle = %p failed with Error : [0x%X]\n",
                       network_context->handle, ( unsigned int )result );
        return result;
    }

    /* Set the send timeout for socket connection. */
    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Set socket send timeout for socket handle = %p timeout = %ld\n",
                   network_context->handle, send_timeout_ms );
    result = cy_socket_setsockopt( network_context->handle, CY_SOCKET_SOL_SOCKET,
                                   CY_SOCKET_SO_SNDTIMEO,
                                   &send_timeout_ms, sizeof( send_timeout_ms ) );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Set send timeout for socket handle = %p failed with Error : [0x%X]\n",
                       network_context->handle, ( unsigned int )result );
        return result;
    }

    if( network_context->disconnect_info.cbf != NULL )
    {
        /* Set the disconnect notification for socket connection. */
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Set socket disconnect notification for socket handle = %p\n",
                       network_context->handle );

        socket_callback.callback = socket_receive_cb;
        socket_callback.arg = (void *)&network_context->disconnect_info;

        result = cy_socket_setsockopt( network_context->handle, CY_SOCKET_SOL_SOCKET,
                                       CY_SOCKET_SO_DISCONNECT_CALLBACK,
                                       &socket_callback, sizeof( socket_callback ) );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Set socket disconnect notification for socket handle = %p failed with Error : [0x%X]\n",
                           network_context->handle, ( unsigned int )result );
            return result;
        }
    }

    if( network_context->receive_info.cbf != NULL )
    {
        /* Set Socket data receive callback */
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Set socket data receive notification for socket handle = %p\n", network_context->handle );

        socket_callback.callback = socket_receive_cb;
        socket_callback.arg = (void *)&network_context->receive_info;

        result = cy_socket_setsockopt( network_context->handle, CY_SOCKET_SOL_SOCKET,
                                       CY_SOCKET_SO_RECEIVE_CALLBACK,
                                       &socket_callback, sizeof( socket_callback ) );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Set socket data receive notification for socket handle = %p failed with Error : [0x%X]\n", network_context->handle, ( unsigned int )result );
            return result;
        }
    }

    return result;
}

cy_rslt_t mtb_websocket_network_disconnect( mtb_websocket_nw_context_t *network_context )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;

    if( network_context == NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid parameter to cy_socket_disconnect.!\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }
    if( network_context->handle != NULL )
    {
        /* Disconnect the network connection. */
        result = cy_socket_disconnect( network_context->handle, 0 );
        if( ( result !=  CY_RSLT_SUCCESS ) && ( result != CY_RSLT_MODULE_SECURE_SOCKETS_NOT_CONNECTED ) )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_socket_disconnect failed with Error : [0x%X]\n", (unsigned int)result );
        }
    }
    return result;
}

cy_rslt_t mtb_websocket_network_delete( mtb_websocket_nw_context_t *network_context )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    cy_rslt_t final_result = CY_RSLT_SUCCESS;

    if( network_context == NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid parameter to cy_socket_disconnect.!\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    /* Free the tls_identity for a secured connection. */
    if( network_context->tls_identity != NULL )
    {
        result = cy_tls_delete_identity( network_context->tls_identity );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_tls_delete_identity failed with Error : [0x%X]\n", (unsigned int)result );
            final_result = result;  /* Save error but continue cleanup */
        }
        network_context->tls_identity = NULL;
    }

    /* Free the root certificates for a secured connection. */
    if( network_context->is_rootca_loaded == true )
    {
        result = cy_tls_release_global_root_ca_certificates();
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_tls_release_global_root_ca_certificates failed with Error : [0x%X]\n", (unsigned int)result );
            if( final_result == CY_RSLT_SUCCESS )
            {
                final_result = result;  /* Save first error */
            }
        }
        network_context->is_rootca_loaded = false;
    }

    if( network_context->handle != NULL )
    {
        /* Clean up the context of secure sockets connections. */
        result = cy_socket_delete( network_context->handle );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_socket_delete failed with Error : [0x%X]\n", (unsigned int)result );
            if( final_result == CY_RSLT_SUCCESS )
            {
                final_result = result;  /* Save first error */
            }
        }
        network_context->handle = NULL;
    }

    return final_result;
}

int32_t mtb_websocket_network_receive( mtb_websocket_nw_context_t *network_context, void *buffer, size_t bytes_recv )
{
    cy_rslt_t result = CY_RSLT_SUCCESS ;
    int32_t bytes_received = -1;

    if( (network_context == NULL) || (buffer == NULL) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid parameter to mtb_websocket_network_receive.!\n" );
        return bytes_received;
    }

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "(Socket handle %p) requesting %lu bytes.\n", network_context->handle, ( unsigned long )bytes_recv );

    result = cy_socket_recv( network_context->handle, buffer, bytes_recv, CY_SOCKET_FLAGS_NONE, (uint32_t *)&bytes_received );
    if( result != CY_RSLT_SUCCESS )
    {
        if( result == CY_RSLT_MODULE_SECURE_SOCKETS_TIMEOUT )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "cy_socket_recv timeout..\n" );
            bytes_received = 0;
        }
        else
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_socket_recv failed with Error = [0x%X]\n", ( unsigned int )result );
            bytes_received = -1;
        }
    }

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "(Socket handle %p) received %lu bytes (requested %lu).\n",
                          network_context->handle, ( unsigned long )bytes_received, ( unsigned long )bytes_recv );
    return bytes_received;
}

int32_t mtb_websocket_network_send( mtb_websocket_nw_context_t *network_context, const void *buffer, size_t bytes_send )
{
    cy_rslt_t result = CY_RSLT_SUCCESS ;
    int32_t bytes_sent = -1;

    if( (network_context == NULL) || (buffer == NULL) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid parameter to mtb_websocket_network_send.!\n" );
        return bytes_sent;
    }
    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "(Socket handle %p) Sending %lu bytes.\n", network_context->handle, ( unsigned long ) bytes_send );

    /* Use non-blocking send to avoid blocking the receive path */
    result = cy_socket_send( network_context->handle, buffer, bytes_send, CY_SOCKET_FLAGS_NONE, (uint32_t *)&bytes_sent );
    if( result != CY_RSLT_SUCCESS )
    {
        /* Check for the send timeout error. */
        if( result == CY_RSLT_MODULE_SECURE_SOCKETS_TIMEOUT )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "cy_socket_send timeout (non-blocking)\n" );
            bytes_sent = 0; /* Return 0 to indicate WOULDBLOCK, not an error */
        }
        else if( result == CY_RSLT_MODULE_SECURE_SOCKETS_WOULDBLOCK )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "cy_socket_send would block (non-blocking mode)\n" );
            bytes_sent = 0; /* Return 0 to indicate WOULDBLOCK */
        }
        else
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_socket_send failed with Error = [0x%X]\n", ( unsigned int )result );
            bytes_sent = -1;
        }
    }

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "(Socket handle %p) sent %lu bytes.\n", network_context->handle, ( unsigned long )bytes_sent );
    return( bytes_sent );
}

cy_rslt_t mtb_websocket_network_register_receive_callback( mtb_websocket_nw_context_t *network_context,
                                                         mtb_websocket_nw_callback_t *receive_cb )
{
    cy_rslt_t result;
    cy_socket_opt_callback_t socket_callback;

    if( (network_context == NULL) || (receive_cb == NULL) || (receive_cb->cbf == NULL) || (network_context->handle == NULL) )
    {
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    /* Store receive callback info in network context */
    network_context->receive_info = *receive_cb;

    /* Set Socket data receive callback */
    socket_callback.callback = socket_receive_cb;
    socket_callback.arg = (void *)&network_context->receive_info;

    result = cy_socket_setsockopt( network_context->handle, CY_SOCKET_SOL_SOCKET,
                                   CY_SOCKET_SO_RECEIVE_CALLBACK,
                                   &socket_callback, sizeof( socket_callback ) );

    return result;
}

cy_rslt_t mtb_websocket_network_deregister_receive_callback( mtb_websocket_nw_context_t *network_context )
{
    cy_rslt_t result;

    if( (network_context == NULL) || (network_context->handle == NULL) )
    {
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    /* Clear receive callback info in network context */
    memset( &network_context->receive_info, 0x00, sizeof( mtb_websocket_nw_callback_t ) );

    /* Unset Socket data receive callback by setting it to NULL */
    result = cy_socket_setsockopt( network_context->handle, CY_SOCKET_SOL_SOCKET,
                                   CY_SOCKET_SO_RECEIVE_CALLBACK,
                                   NULL, 0 );

    return result;
}
