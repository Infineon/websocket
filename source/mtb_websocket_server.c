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

/** @file mtb_websocket_server.c
 *  WebSocket server implementation with multi-client support
 */

#include "mtb_websocket_internal.h"

#if defined(__cplusplus)
extern "C" {
#endif

/******************************************************
 *              Server Management
 ******************************************************/

/* Forward declaration */
static cy_rslt_t mtb_websocket_server_accept_connection( mtb_websocket_t server_handle, mtb_websocket_t *client_handle, cy_socket_sockaddr_t *client_address, uint32_t *address_length );

/* Connection accept callback for server socket */
static cy_rslt_t websocket_server_connection_accept_callback( cy_socket_t socket_handle, void *arg )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_t client_handle;
    cy_socket_sockaddr_t client_address;
    uint32_t address_length = sizeof( client_address );

    if( arg == NULL )
    {
        return CY_RSLT_SUCCESS;
    }

    /* Accept the incoming connection */
    result = mtb_websocket_server_accept_connection( (mtb_websocket_t)arg, &client_handle, &client_address, &address_length );
    if( result == CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "New client connection accepted\n" );
        /* The accept function handles notification to application */
    }
    else
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to accept client connection: [0x%X]\n", (unsigned int)result );
    }

    return result;
}

cy_rslt_t mtb_websocket_create_server( mtb_websocket_ssl_credentials_t *security,
                                      mtb_websocket_t *server_handle )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_object_t *websocket_obj = NULL;

    if( server_handle == NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_create_server()..!\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    if( (websocket_lib_init_status == false) || (websocket_db_mutex_init_status == false) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Library init is not done/Global mutex is not initialized..!\n " );
        return MTB_RSLT_MODULE_WEBSOCKET_NOT_INITIALIZED;
    }

    result = cy_rtos_get_mutex( &websocket_db_mutex, CY_RTOS_NEVER_TIMEOUT );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_rtos_get_mutex failed with Error : [0x%X] \n", (unsigned int)result );
        return result;
    }

    /* Check if server already exists */
    if( websocket_server_created )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "WebSocket server already created. Only one server instance is supported..!\n" );
        (void)cy_rtos_set_mutex( &websocket_db_mutex );
        return MTB_RSLT_MODULE_WEBSOCKET_CREATE_FAIL;
    }

    websocket_obj = (mtb_websocket_object_t *)malloc( sizeof( mtb_websocket_object_t ) );
    if( websocket_obj == NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Memory not available to create WebSocket server object..!\n" );
        (void)cy_rtos_set_mutex( &websocket_db_mutex );
        return MTB_RSLT_MODULE_WEBSOCKET_NOMEM;
    }

    memset( websocket_obj, 0x00, sizeof( mtb_websocket_object_t ) );

    websocket_obj->role = MTB_WEBSOCKET_SERVER;
    websocket_obj->state = MTB_WEBSOCKET_STATE_INIT;
    websocket_obj->ref_count = 0;
    websocket_obj->is_being_deleted = false;
    websocket_obj->server_clients = NULL;
    websocket_obj->websocket_magic_header = MTB_WEBSOCKET_MAGIC_HEADER;
    websocket_obj->websocket_magic_footer = MTB_WEBSOCKET_MAGIC_FOOTER;

    if( security != NULL )
    {
        websocket_obj->security.alpnprotos = security->alpnprotos;
        websocket_obj->security.alpnprotoslen = security->alpnprotoslen;
        websocket_obj->security.sni_host_name = security->sni_host_name;
        websocket_obj->security.sni_host_name_size = security->sni_host_name_size;
        websocket_obj->security.root_ca = security->root_ca;
        websocket_obj->security.root_ca_size = security->root_ca_size;
        websocket_obj->security.root_ca_verify_mode = (mtb_websocket_nw_rootca_verify_mode_t)security->root_ca_verify_mode;
        websocket_obj->security.root_ca_location = (mtb_websocket_nw_cert_key_location_t)security->root_ca_location;
        websocket_obj->security.certificate = security->certificate;
        websocket_obj->security.certificate_size = security->certificate_size;
        websocket_obj->security.private_key = security->private_key;
        websocket_obj->security.private_key_size = security->private_key_size;
        websocket_obj->security.cert_key_location = (mtb_websocket_nw_cert_key_location_t)security->cert_key_location;
        websocket_obj->is_security_configured = true;
    }
    else
    {
        websocket_obj->is_security_configured = false;
    }

    /* Initialize server client management */
    result = websocket_server_init_client_management( (mtb_websocket_t)websocket_obj );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "websocket_server_init_client_management failed with Error : [0x%X] \n", (unsigned int)result );
        free( websocket_obj );
        (void)cy_rtos_set_mutex( &websocket_db_mutex );
        return result;
    }

    result = cy_rtos_init_mutex2( &(websocket_obj->process_mutex), true );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_rtos_init_mutex2 failed with Error : [0x%X] \n", (unsigned int)result );
        websocket_server_cleanup_client_management( (mtb_websocket_t)websocket_obj );
        free( websocket_obj );
        (void)cy_rtos_set_mutex( &websocket_db_mutex );
        return result;
    }

    /* Server instance creation - no slot management needed */

    *server_handle = (void *)websocket_obj;

    websocket_server_instance = websocket_obj;
    websocket_server_created = true;

    result = cy_rtos_set_mutex( &websocket_db_mutex );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_rtos_set_mutex failed with Error : [0x%X] \n", (unsigned int)result );
    }

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "WebSocket server object created successfully..\n" );
    return result;
}

cy_rslt_t mtb_websocket_server_start( mtb_websocket_t server_handle, mtb_websocket_sockaddr_t *address, uint32_t address_length, uint8_t max_conn )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_object_t *websocket_obj = NULL;
    cy_socket_sockaddr_t sock_addr;

    if( (server_handle == NULL) || (address == NULL) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_server_start()..!\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    websocket_obj = (mtb_websocket_object_t *)server_handle;

    if( !is_websocket_obj_valid( server_handle ) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid WebSocket handle..!\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_INVALID_HANDLE;
    }

    if( websocket_obj->role != MTB_WEBSOCKET_SERVER )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "WebSocket handle is not a server..!\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    result = cy_rtos_get_mutex( &(websocket_obj->process_mutex), CY_RTOS_NEVER_TIMEOUT );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to get process mutex for server start: [0x%X] \n", (unsigned int)result );
        return result;
    }

    /* Check if the server is already started and listening */
    if( websocket_obj->role == MTB_WEBSOCKET_SERVER && websocket_obj->state == MTB_WEBSOCKET_STATE_LISTENING )
    {
        (void)cy_rtos_set_mutex( &(websocket_obj->process_mutex) );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "WebSocket server is already started and listening for connections.. on port %d!\n", websocket_obj->network_context.address.port );
        return CY_RSLT_SUCCESS;
    }

    /* Create server listening socket using network layer */
    mtb_websocket_nw_callback_t disconnect_callback;
    disconnect_callback.cbf = NULL; /* Server doesn't need disconnect callback here */
    disconnect_callback.user_data = NULL;

    result = mtb_websocket_network_create( &(websocket_obj->network_context), NULL,
                                         (websocket_obj->is_security_configured) ? &(websocket_obj->security) : NULL,
                                         &disconnect_callback, NULL, true );
    if( result != CY_RSLT_SUCCESS )
    {
        (void)cy_rtos_set_mutex( &(websocket_obj->process_mutex) );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to create server network context: [0x%X]\n", (unsigned int)result );
        return result;
    }
    else
    {
        if( websocket_obj->is_security_configured )
        {
            mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "TLS mode enabled: server socket should be TLS. Socket handle: %p\n", websocket_obj->network_context.handle);
        }
        else
        {
            mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Non-TLS mode: server socket is plain TCP. Socket handle: %p\n", websocket_obj->network_context.handle);
        }
    }

    /* Set the server address for binding */
    websocket_obj->network_context.address.port = address->port;
    websocket_obj->network_context.address.ip_address.version = address->ip_address.version;
    if( address->ip_address.version == CY_SOCKET_IP_VER_V4 )
    {
        websocket_obj->network_context.address.ip_address.ip.v4 = address->ip_address.ip.v4;
    }
    else if( address->ip_address.version == CY_SOCKET_IP_VER_V6 )
    {
        memcpy( websocket_obj->network_context.address.ip_address.ip.v6, address->ip_address.ip.v6, sizeof(address->ip_address.ip.v6) );
    }

    /* Set socket options for connection acceptance */
    cy_socket_opt_callback_t socket_option;
    socket_option.callback = websocket_server_connection_accept_callback;
    socket_option.arg = (void *)websocket_obj;

    result = cy_socket_setsockopt( websocket_obj->network_context.handle, CY_SOCKET_SOL_SOCKET, CY_SOCKET_SO_CONNECT_REQUEST_CALLBACK, &socket_option, sizeof( socket_option ) );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to set socket callback: [0x%X]\n", (unsigned int)result );
        /* Continue - not critical */
    }

    /* Set socket to non-blocking mode */
    uint32_t nonblocking = 1;
    result = cy_socket_setsockopt( websocket_obj->network_context.handle, CY_SOCKET_SOL_SOCKET, CY_SOCKET_SO_NONBLOCK, &nonblocking, sizeof( nonblocking ) );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to set non-blocking mode: [0x%X]\n", (unsigned int)result );
        /* Continue - not critical for basic functionality */
    }

    /* Bind socket to the specified address */
    memset( &sock_addr, 0x00, sizeof(cy_socket_sockaddr_t) );
    sock_addr.port = address->port;
    sock_addr.ip_address.version = address->ip_address.version;
    if( address->ip_address.version == CY_SOCKET_IP_VER_V4 )
    {
        sock_addr.ip_address.ip.v4 = address->ip_address.ip.v4;
    }
    else if( address->ip_address.version == CY_SOCKET_IP_VER_V6 )
    {
        memcpy( sock_addr.ip_address.ip.v6, address->ip_address.ip.v6, sizeof(address->ip_address.ip.v6) );
    }

    result = cy_socket_bind( websocket_obj->network_context.handle, &sock_addr, address_length );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_network_delete( &(websocket_obj->network_context) );
        (void)cy_rtos_set_mutex( &(websocket_obj->process_mutex) );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to bind server socket: [0x%X]\n", (unsigned int)result );
        return result;
    }

    /* Start listening for connections */
    result = cy_socket_listen( websocket_obj->network_context.handle, max_conn );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_network_delete( &(websocket_obj->network_context) );
        (void)cy_rtos_set_mutex( &(websocket_obj->process_mutex) );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to listen on server socket: [0x%X]\n", (unsigned int)result );
        return result;
    }

    /* Update server state */
    websocket_obj->state = MTB_WEBSOCKET_STATE_LISTENING;
    websocket_notify_state_change( server_handle, MTB_WEBSOCKET_STATE_LISTENING );

    /* Store server configuration */
    websocket_obj->server_info.port = address->port;

    (void)cy_rtos_set_mutex( &(websocket_obj->process_mutex) );

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "WebSocket server started and listening on port %d\n", websocket_obj->server_info.port );
    return result;
}

cy_rslt_t mtb_websocket_server_stop( mtb_websocket_t server_handle )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_object_t *websocket_obj = NULL;

    if( server_handle == NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_server_stop()..!\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    websocket_obj = (mtb_websocket_object_t *)server_handle;

    if( !is_websocket_obj_valid( server_handle ) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid WebSocket handle..!\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_INVALID_HANDLE;
    }

    if( websocket_obj->role != MTB_WEBSOCKET_SERVER )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "WebSocket handle is not a server..!\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    result = cy_rtos_get_mutex( &(websocket_obj->process_mutex), CY_RTOS_NEVER_TIMEOUT );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to get process mutex for server stop: [0x%X] \n", (unsigned int)result );
        return result;
    }

    /* Close the listening socket if it exists */
    if( websocket_obj->network_context.handle != NULL )
    {
        /* Clean up network resources including TLS identity */
        (void)mtb_websocket_network_delete( &(websocket_obj->network_context) );
        websocket_obj->network_context.handle = NULL;
    }

    /* Disconnect and fully clean up all connected clients.
     * Pass 1 (under client_list_mutex): Mark clients as being deleted,
     *   disconnect their sockets (to abort pending I/O), remove from list.
     * Pass 2 (without client_list_mutex): Acquire each client's process_mutex
     *   (waits for the event thread to finish), then free resources.
     */
    if( websocket_obj->server_clients != NULL )
    {
        /* Stack-local array: immune to concurrent modification by other threads.
         * Client objects stored here are protected by is_being_deleted flag set in
         * Pass 1, ensuring no other code path (disconnect_client, event thread) will
         * attempt to free them concurrently. Pass 2 acquires each client's
         * process_mutex to guarantee the event thread has finished before freeing. */
        mtb_websocket_object_t *clients_to_free[MTB_WEBSOCKET_MAX_CLIENTS_PER_SERVER];
        uint8_t clients_to_free_count = 0;
        memset( clients_to_free, 0, sizeof( clients_to_free ) );

        cy_rslt_t mutex_result = cy_rtos_get_mutex( &(websocket_obj->server_clients->client_list_mutex), CY_RTOS_NEVER_TIMEOUT );
        if( mutex_result == CY_RSLT_SUCCESS )
        {
            /* Pass 1: Mark, disconnect, and remove all clients from the list.*/
            for( uint8_t i = 0; i < MTB_WEBSOCKET_MAX_CLIENTS_PER_SERVER; i++ )
            {
                if( websocket_obj->server_clients->clients[i].client_handle != NULL ||
                    websocket_obj->server_clients->clients[i].is_active )
                {
                    mtb_websocket_object_t *client_obj = (mtb_websocket_object_t *)websocket_obj->server_clients->clients[i].client_handle;

                    if( client_obj == NULL || client_obj->is_being_deleted )
                    {
                        memset( &websocket_obj->server_clients->clients[i], 0, sizeof( mtb_websocket_client_info_t ) );
                        continue;
                    }

                    /* Mark as being deleted so the event thread skips this client */
                    client_obj->is_being_deleted = true;

                    /* Remove from list before releasing mutex */
                    websocket_obj->server_clients->clients[i].client_handle = NULL;
                    websocket_obj->server_clients->clients[i].is_active = false;

                    /* Disconnect socket to abort any pending cy_socket_recv in event thread */
                    mtb_websocket_network_disconnect( &(client_obj->network_context) );

                    if( clients_to_free_count < MTB_WEBSOCKET_MAX_CLIENTS_PER_SERVER )
                    {
                        clients_to_free[clients_to_free_count++] = client_obj;
                    }

                    memset( &websocket_obj->server_clients->clients[i], 0, sizeof( mtb_websocket_client_info_t ) );
                }
            }
            websocket_obj->server_clients->active_client_count = 0;

            /* Release client_list_mutex so the event thread can finish any
             * in-progress CLOSE frame handling that is waiting on this mutex. */
            (void)cy_rtos_set_mutex( &(websocket_obj->server_clients->client_list_mutex) );
        }

        /* Pass 2: Free client resources outside of client_list_mutex.
         * Acquire each client's process_mutex first to ensure the event thread
         * (which holds process_mutex during wslay_event_recv) has finished. */
        for( uint8_t j = 0; j < clients_to_free_count; j++ )
        {
            mtb_websocket_object_t *client_obj = clients_to_free[j];
            if( client_obj == NULL )
            {
                continue;
            }

            /* Wait for event thread to release this client's process_mutex */
            (void)cy_rtos_get_mutex( &(client_obj->process_mutex), CY_RTOS_NEVER_TIMEOUT );

            /* Free WSLAY context */
            if( client_obj->client_event_context != NULL )
            {
                wslay_event_context_free( client_obj->client_event_context );
                client_obj->client_event_context = NULL;
            }

            /* Delete client's network context (socket handle) */
            mtb_websocket_network_delete( &(client_obj->network_context) );

            /* Release and deinit client's process mutex */
            (void)cy_rtos_set_mutex( &(client_obj->process_mutex) );
            cy_rslt_t deinit_result = cy_rtos_deinit_mutex( &(client_obj->process_mutex) );
            if( deinit_result != CY_RSLT_SUCCESS )
            {
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to deinit client process mutex: [0x%X]\n", (unsigned int)deinit_result );
                /* Continue with cleanup despite mutex deinit failure */
            }

            /* Clear magic numbers to invalidate the object */
            client_obj->websocket_magic_header = 0;
            client_obj->websocket_magic_footer = 0;

            /* Free the client object itself */
            free( client_obj );
            clients_to_free[j] = NULL;
        }
        clients_to_free_count = 0;
    }

    /* Update server state */
    websocket_change_state_safe( server_handle, MTB_WEBSOCKET_STATE_CLOSED );

    (void)cy_rtos_set_mutex( &(websocket_obj->process_mutex) );

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "WebSocket server stopped\n" );
    return result;
}

static cy_rslt_t mtb_websocket_server_accept_connection( mtb_websocket_t server_handle, mtb_websocket_t *client_handle, cy_socket_sockaddr_t *client_address, uint32_t *address_length )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_object_t *server_obj = NULL;
    mtb_websocket_object_t *client_obj = NULL;
    cy_socket_t client_socket = NULL;
    uint32_t nonblocking = 0;
    mtb_websocket_callback_event_t receive_event;

    if( (server_handle == NULL) || (client_handle == NULL) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_server_accept_connection()\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    server_obj = (mtb_websocket_object_t *)server_handle;

    if( !is_websocket_obj_valid( server_handle ) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid WebSocket server handle\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_INVALID_HANDLE;
    }

    if( server_obj->role != MTB_WEBSOCKET_SERVER || server_obj->state != MTB_WEBSOCKET_STATE_LISTENING )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Server is not listening for connections\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_ERROR;
    }

    /* Set socket to blocking mode */
    nonblocking = 0;
    result = cy_socket_setsockopt( server_obj->network_context.handle, CY_SOCKET_SOL_SOCKET, CY_SOCKET_SO_NONBLOCK, &nonblocking, sizeof( nonblocking ) );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to set blocking mode: [0x%X]\n", (unsigned int)result );
        /* Continue - not critical for basic functionality */
    }

    /* Accept incoming connection */
    result = cy_socket_accept( server_obj->network_context.handle, client_address, address_length, &client_socket );
    if( result != CY_RSLT_SUCCESS )
    {
        if( result == CY_RSLT_MODULE_SECURE_SOCKETS_WOULDBLOCK )
        {
            /* No pending connections - this is normal for non-blocking socket */
            return result;
        }
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to accept client connection: [0x%X]\n", (unsigned int)result );
        return result;
    }
    else
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Client connection accepted. Socket handle: %p\n", client_socket );
    }

    /* Set socket to non-blocking mode */
    nonblocking = 1;
    result = cy_socket_setsockopt( server_obj->network_context.handle, CY_SOCKET_SOL_SOCKET, CY_SOCKET_SO_NONBLOCK, &nonblocking, sizeof( nonblocking ) );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to set non-blocking mode: [0x%X]\n", (unsigned int)result );
        /* Continue - not critical for basic functionality */
    }
    /* Create client WebSocket object */
    client_obj = (mtb_websocket_object_t *)malloc( sizeof( mtb_websocket_object_t ) );
    if( client_obj == NULL )
    {
        cy_socket_delete( client_socket );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to allocate memory for client object\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_NOMEM;
    }

    /* Initialize client object */
    memset( client_obj, 0, sizeof( mtb_websocket_object_t ) );
    client_obj->role = MTB_WEBSOCKET_CLIENT;  /* From server perspective, this represents a connected client */
    client_obj->state = MTB_WEBSOCKET_STATE_HANDSHAKE;
    client_obj->network_context.handle = client_socket;
    client_obj->network_context.tls_identity = NULL;
    client_obj->network_context.is_rootca_loaded = false;
    client_obj->network_context.is_secured = server_obj->is_security_configured;
    if( client_obj->network_context.is_secured )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Client connection is secured with TLS\n" );
    }
    else
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Client connection is not secured (plain TCP)\n" );
    }

    client_obj->ref_count = 0;
    client_obj->is_being_deleted = false;

    /* Store client address for later use */
    if( client_address != NULL && *address_length >= sizeof( cy_socket_sockaddr_t ) )
    {
        client_obj->client_address.port = client_address->port;
        client_obj->client_address.ip_address.version = client_address->ip_address.version;
        if (client_address->ip_address.version == CY_SOCKET_IP_VER_V4)
        {
            client_obj->client_address.ip_address.ip.v4 = client_address->ip_address.ip.v4;
        }
        else if (client_address->ip_address.version == CY_SOCKET_IP_VER_V6)
        {
            memcpy(client_obj->client_address.ip_address.ip.v6, client_address->ip_address.ip.v6, sizeof(client_address->ip_address.ip.v6));
        }
        client_obj->has_client_address = true;
    }
    else
    {
        memset( &client_obj->client_address, 0, sizeof( cy_socket_sockaddr_t ) );
        client_obj->has_client_address = false;
    }

    /* Initialize client process mutex */
    result = cy_rtos_init_mutex2( &(client_obj->process_mutex), true );
    if( result != CY_RSLT_SUCCESS )
    {
        free( client_obj );
        cy_socket_delete( client_socket );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to initialize client process mutex: [0x%X]\n", (unsigned int)result );
        return result;
    }

    /* Set magic numbers for validation */
    client_obj->websocket_magic_header = MTB_WEBSOCKET_MAGIC_HEADER;
    client_obj->websocket_magic_footer = MTB_WEBSOCKET_MAGIC_FOOTER;

    /* Set up network callbacks for the client */
    cy_socket_opt_callback_t socket_option;
    socket_option.callback = websocket_network_disconnect_callback;
    socket_option.arg = (void *)client_obj;

    /* Set socket receive timeout to prevent hanging */
    uint32_t recv_timeout = MTB_WEBSOCKET_MESSAGE_RECEIVE_TIMEOUT_MS; /* Use configured timeout */
    result = cy_socket_setsockopt( client_socket, CY_SOCKET_SOL_SOCKET, CY_SOCKET_SO_RCVTIMEO, &recv_timeout, sizeof( recv_timeout ) );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to set socket receive timeout: [0x%X]\n", (unsigned int)result );
        /* Continue - not critical */
    }

    result = cy_socket_setsockopt( client_socket, CY_SOCKET_SOL_SOCKET, CY_SOCKET_SO_DISCONNECT_CALLBACK, &socket_option, sizeof( socket_option ) );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to set client disconnect callback: [0x%X]\n", (unsigned int)result );
    }

    /* Register receive callback immediately for handshake processing */
    socket_option.callback = websocket_network_receive_callback;
    result = cy_socket_setsockopt( client_socket, CY_SOCKET_SOL_SOCKET, CY_SOCKET_SO_RECEIVE_CALLBACK, &socket_option, sizeof( socket_option ) );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to set client receive callback for handshake: [0x%X]\n", (unsigned int)result );
    }

    /* Configure TLS for the client socket if server is TLS enabled */
    if( server_obj->is_security_configured )
    {
        /* Set TLS identity on client socket (inherited from server) */
        result = cy_socket_setsockopt( client_socket, CY_SOCKET_SOL_TLS, CY_SOCKET_SO_TLS_IDENTITY,
                                     server_obj->network_context.tls_identity, sizeof( server_obj->network_context.tls_identity ) );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to set TLS identity on client socket: [0x%X]\n", (unsigned int)result );
        }

        /* Set TLS authentication mode for client connections */
        cy_socket_tls_auth_mode_t tls_auth_mode = (cy_socket_tls_auth_mode_t)server_obj->security.root_ca_verify_mode;
        result = cy_socket_setsockopt( client_socket, CY_SOCKET_SOL_TLS, CY_SOCKET_SO_TLS_AUTH_MODE,
                                     &tls_auth_mode, sizeof( tls_auth_mode ) );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to set TLS auth mode on client socket: [0x%X]\n", (unsigned int)result );
        }
    }

    *client_handle = (mtb_websocket_t)client_obj;

    /* Manually queue a DATA_RECEIVE event to check for data that arrived before callback was registered */
    /* This handles the race condition where client sends HTTP request immediately after TCP handshake */

    memset( &receive_event, 0x00, sizeof( mtb_websocket_callback_event_t ) );
    receive_event.socket_event = MTB_WEBSOCKET_SOCKET_EVENT_DATA_RECEIVE;
    receive_event.websocket_handle = (mtb_websocket_t)client_obj;

    result = cy_rtos_put_queue( &websocket_event_queue, (void *)&receive_event, MTB_WEBSOCKET_EVENT_QUEUE_TIMEOUT_IN_MSEC, false );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to queue initial receive event: [0x%X]\n", (unsigned int)result );
    }

    /* Note: Client will be added to server management only after successful WebSocket handshake */

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "TCP client connection accepted, waiting for WebSocket handshake\n" );
    return CY_RSLT_SUCCESS;
}

static cy_rslt_t websocket_server_handle_handshake( mtb_websocket_t client_handle )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_object_t *client_obj = (mtb_websocket_object_t *)client_handle;
    char http_request[2048];
    char http_response[512];
    char websocket_key[64] = {0};
    char accept_key[64] = {0};
    char *key_start, *line_start, *line_end;
    int32_t bytes_received;
    bool upgrade_found = false, connection_found = false, key_found = false;

    if( !is_websocket_obj_valid( client_handle ) || client_obj->state != MTB_WEBSOCKET_STATE_HANDSHAKE )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid client handle or not in handshake state\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    memset( http_request, 0, sizeof( http_request ) );
    memset( http_response, 0, sizeof( http_response ) );

    /* Receive HTTP handshake request */
    bytes_received = mtb_websocket_network_receive( &client_obj->network_context, (uint8_t *)http_request, sizeof( http_request ) - 1 );
    if( bytes_received <= 0 )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to receive handshake request: %d\n", bytes_received );
        /* Don't fail immediately - might be a timing issue, return success to retry later */
        return CY_RSLT_SUCCESS;
    }

    http_request[bytes_received] = '\0';
    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Received handshake request:\n%s\n", http_request );

    /* Validate HTTP GET request */
    if( strncmp( http_request, "GET ", 4 ) != 0 )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid HTTP method. Expected GET\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_HANDSHAKE_FAILED;
    }

    /* Parse headers line by line */
    line_start = http_request;
    while( (line_end = strstr( line_start, "\r\n" )) != NULL )
    {
        *line_end = '\0'; /* Temporarily null-terminate the line */

        /* Check for Upgrade: websocket header */
        if( strncasecmp( line_start, "Upgrade:", 8 ) == 0 )
        {
            if( strstr( line_start, "websocket" ) != NULL )
            {
                upgrade_found = true;
            }
        }
        /* Check for Connection: Upgrade header */
        else if( strncasecmp( line_start, "Connection:", 11 ) == 0 )
        {
            if( strstr( line_start, "Upgrade" ) != NULL || strstr( line_start, "upgrade" ) != NULL )
            {
                connection_found = true;
            }
        }
        /* Extract Sec-WebSocket-Key */
        else if( strncasecmp( line_start, "Sec-WebSocket-Key:", 18 ) == 0 )
        {
            key_start = line_start + 18;
            /* Skip whitespace */
            while( *key_start == ' ' || *key_start == '\t' ) key_start++;

            /* Copy key value */
            strncpy( websocket_key, key_start, sizeof( websocket_key ) - 1 );
            websocket_key[sizeof( websocket_key ) - 1] = '\0';
            key_found = true;
        }

        *line_end = '\r'; /* Restore the original character */
        line_start = line_end + 2; /* Move to next line */

        /* Stop if we hit the end of headers */
        if( line_start[0] == '\r' && line_start[1] == '\n' ) break;
    }

    /* Validate required headers */
    if( !upgrade_found )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Missing 'Upgrade: websocket' header\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_HANDSHAKE_FAILED;
    }

    if( !connection_found )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Missing 'Connection: Upgrade' header\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_HANDSHAKE_FAILED;
    }

    if( !key_found || strlen( websocket_key ) == 0 )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Missing or invalid 'Sec-WebSocket-Key' header\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_HANDSHAKE_FAILED;
    }

    /* Calculate accept key */
    websocket_calculate_accept_key( websocket_key, accept_key );

    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "WebSocket Key: '%s'\n", websocket_key);
    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Accept Key: '%s'\n", accept_key);

    /* Construct HTTP response */
    snprintf( http_response, sizeof( http_response ),
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Connection: Upgrade\r\n"
        "Upgrade: websocket\r\n"
        "Sec-WebSocket-Accept: %s\r\n"
        "Server: MTB-WebSocket/1.0\r\n"
        "\r\n",
        accept_key);

    /* Send handshake response */
    int32_t bytes_sent = mtb_websocket_network_send(&client_obj->network_context, (const uint8_t *)http_response, strlen( http_response ));
    if( bytes_sent != (int32_t)strlen( http_response ) )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to send handshake response: %d\n", bytes_sent);
        return MTB_RSLT_MODULE_WEBSOCKET_HANDSHAKE_FAILED;
    }

    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Sent handshake response:\n%s", http_response);

    /* Initialize WSLAY context for the client */
    result = wslay_event_context_server_init( &client_obj->client_event_context, &ws_client_callbacks, client_obj );
    if( result != 0 )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to initialize WSLAY server context: %d\n", result);
        return MTB_RSLT_MODULE_WEBSOCKET_ERROR;
    }

    /* Transition to OPEN state */
    client_obj->state = MTB_WEBSOCKET_STATE_OPEN;
    websocket_notify_state_change( client_handle, MTB_WEBSOCKET_STATE_OPEN );

    /* Now that handshake is complete, add client to server management */
    mtb_websocket_t server_handle = NULL;
    if( websocket_server_instance != NULL )
    {
        server_handle = (mtb_websocket_t)websocket_server_instance;

        /* Add client to server's client management now that WebSocket connection is established */
        mtb_websocket_sockaddr_t *client_addr_ptr = client_obj->has_client_address ? &client_obj->client_address : NULL;
        uint8_t assigned_client_id = 0;

        result = websocket_server_add_client( server_handle, client_handle, client_addr_ptr, &assigned_client_id );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to add client to server management after handshake: [0x%X]\n", (unsigned int)result);
            return result;
        }

        /* Notify successful WebSocket client connection with the assigned client_id */
        websocket_notify_client_accepted( server_handle, client_handle, client_addr_ptr, assigned_client_id );
    }

    /* Receive callback is already registered - no need to register again */
    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "WebSocket handshake completed - client added to server management\n");

    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_INFO, "WebSocket handshake completed successfully. Client is now connected\n");
    return CY_RSLT_SUCCESS;
}

cy_rslt_t mtb_websocket_server_process_client_data( mtb_websocket_t client_handle )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_object_t *client_obj = (mtb_websocket_object_t *)client_handle;

    if( !is_websocket_obj_valid( client_handle ) )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid client handle\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    /* Skip processing if client is being deleted (e.g. server_stop in progress) */
    if( client_obj->is_being_deleted )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Client is being deleted, skipping data processing\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    if( client_obj->state == MTB_WEBSOCKET_STATE_HANDSHAKE )
    {
        /* Handle WebSocket handshake */
        result = websocket_server_handle_handshake( client_handle );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "WebSocket handshake failed: [0x%X]. Closing TCP connection\n", (unsigned int)result);

            /* Client was never added to server management during handshake, so no need to remove */

            /* Mark as being deleted to prevent concurrent access from event queue */
            client_obj->is_being_deleted = true;

            /* Disconnect then delete the socket to avoid cy_socket_delete on a connected socket */
            if( client_obj->network_context.handle != NULL )
            {
                mtb_websocket_network_disconnect(&(client_obj->network_context));
                mtb_websocket_network_delete(&(client_obj->network_context));
                client_obj->network_context.handle = NULL;
            }

            /* Clean up and free the client object (allocated during accept_connection) */
            cy_rtos_deinit_mutex( &(client_obj->process_mutex) );
            client_obj->websocket_magic_header = 0;
            client_obj->websocket_magic_footer = 0;
            free( client_obj );
            client_obj = NULL;

            /* No callback to application for handshake failure */
        }
        return result;
    }
    else if( client_obj->state == MTB_WEBSOCKET_STATE_OPEN )
    {
        /* Process WebSocket frames */
        if( client_obj->client_event_context != NULL )
        {
            int wslay_result = wslay_event_recv( client_obj->client_event_context );
            if( wslay_result != 0 )
            {
                mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "WSLAY receive error: %d\n", wslay_result);
                return MTB_RSLT_MODULE_WEBSOCKET_RECEIVE_FAIL;
            }
        }
        return CY_RSLT_SUCCESS;
    }

    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "Client in unexpected state: %d\n", client_obj->state);
    return MTB_RSLT_MODULE_WEBSOCKET_ERROR;
}

/******************************************************
 *           Server Client Management Functions
 ******************************************************/

cy_rslt_t websocket_server_init_client_management( mtb_websocket_t server_handle )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_object_t *server_obj = (mtb_websocket_object_t *)server_handle;

    if( !is_websocket_obj_valid( server_obj ) || server_obj->role != MTB_WEBSOCKET_SERVER )
    {
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    server_obj->server_clients = (mtb_websocket_server_clients_t *)malloc( sizeof(mtb_websocket_server_clients_t) );
    if( server_obj->server_clients == NULL )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to allocate memory for server client management\n");
        return MTB_RSLT_MODULE_WEBSOCKET_NOMEM;
    }

    memset( server_obj->server_clients, 0, sizeof( mtb_websocket_server_clients_t ) );
    server_obj->server_clients->active_client_count = 0;

    result = cy_rtos_init_mutex( &(server_obj->server_clients->client_list_mutex) );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to initialize client list mutex: [0x%X]\n", (unsigned int)result);
        free( server_obj->server_clients );
        server_obj->server_clients = NULL;
        return result;
    }

    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Server client management initialized successfully\n");
    return CY_RSLT_SUCCESS;
}

cy_rslt_t websocket_server_add_client( mtb_websocket_t server_handle, mtb_websocket_t client_handle, mtb_websocket_sockaddr_t *client_address, uint8_t *client_id )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    uint8_t i;
    uint8_t found_slot = 0;
    bool slot_found = false;
    mtb_websocket_object_t *server_obj = (mtb_websocket_object_t *)server_handle;

    if( !is_websocket_obj_valid(server_obj) || server_obj->server_clients == NULL || client_handle == NULL )
    {
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    result = cy_rtos_get_mutex( &(server_obj->server_clients->client_list_mutex), CY_RTOS_NEVER_TIMEOUT );
    if( result != CY_RSLT_SUCCESS )
    {
        return result;
    }

    /* Find first empty slot and sweep remaining inactive slots for invalid orphans.
     * Do NOT break early so that all inactive slots are inspected. */
    for( i = 0; i < MTB_WEBSOCKET_MAX_CLIENTS_PER_SERVER; i++ )
    {
        if( !server_obj->server_clients->clients[i].is_active )
        {
            if( !slot_found )
            {
                /* This is the first inactive slot - use it for the new client.
                 * If this slot still holds an orphaned client_obj from a
                 * graceful disconnect (websocket_server_remove_client only clears
                 * is_active, preserving client_handle), free it now.
                 * Note: active_client_count is already correct because
                 * remove_client() decremented it when is_active was set to false. */
                if( server_obj->server_clients->clients[i].client_handle != NULL )
                {
                    mtb_websocket_object_t *orphan = (mtb_websocket_object_t *)server_obj->server_clients->clients[i].client_handle;

                    /* Validate the orphan pointer before dereferencing.
                     * If the object was already freed or corrupted, skip cleanup
                     * and just clear the dangling pointer. */
                    if( !is_websocket_obj_valid( (mtb_websocket_t)orphan ) )
                    {
                        server_obj->server_clients->clients[i].client_handle = NULL;
                        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Invalid orphan in slot %d, clearing dangling pointer\n", i );
                    }
                    else
                    {
                        orphan->is_being_deleted = true;

                        /* Disconnect socket to abort any pending I/O in event thread */
                        mtb_websocket_network_disconnect( &(orphan->network_context) );

                        /* Acquire process_mutex to ensure the event thread has finished
                         * any in-progress wslay_event_recv on this client before freeing. */
                        (void)cy_rtos_get_mutex( &(orphan->process_mutex), CY_RTOS_NEVER_TIMEOUT );

                        if( orphan->client_event_context != NULL )
                        {
                            wslay_event_context_free( orphan->client_event_context );
                            orphan->client_event_context = NULL;
                        }
                        mtb_websocket_network_delete( &(orphan->network_context) );

                        (void)cy_rtos_set_mutex( &(orphan->process_mutex) );
                        cy_rtos_deinit_mutex( &(orphan->process_mutex) );

                        orphan->websocket_magic_header = 0;
                        orphan->websocket_magic_footer = 0;
                        free( orphan );
                        server_obj->server_clients->clients[i].client_handle = NULL;
                        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Cleaned up orphaned client in slot %d\n", i );
                    }
                }
                slot_found = true;
                found_slot = i;
                /* Continue loop to sweep remaining inactive slots for invalid orphans */
            }
            else
            {
                /* Already found our target slot; clear any invalid orphan pointers
                 * in remaining inactive slots to prevent accumulation of dangling pointers.
                 * Only clear invalid ones here; valid orphans will be cleaned up by
                 * the next add_client call, server_stop, or cleanup_client_management. */
                if( server_obj->server_clients->clients[i].client_handle != NULL )
                {
                    mtb_websocket_object_t *other = (mtb_websocket_object_t *)server_obj->server_clients->clients[i].client_handle;
                    if( !is_websocket_obj_valid( (mtb_websocket_t)other ) )
                    {
                        server_obj->server_clients->clients[i].client_handle = NULL;
                        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Cleared invalid orphan pointer in slot %d\n", i );
                    }
                }
            }
        }
    }

    if( !slot_found )
    {
        (void)cy_rtos_set_mutex( &(server_obj->server_clients->client_list_mutex) );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "No available slots for new client\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_NO_CLIENT_SLOT;
    }

    /* Add client to list using the found slot */
    server_obj->server_clients->clients[found_slot].client_handle = client_handle;
    server_obj->server_clients->clients[found_slot].client_id = found_slot;
    if( client_address != NULL )
    {
        memcpy( &server_obj->server_clients->clients[found_slot].client_address, client_address, sizeof( mtb_websocket_sockaddr_t ) );
    }
    cy_rtos_get_time( &server_obj->server_clients->clients[found_slot].connect_time );
    server_obj->server_clients->clients[found_slot].messages_sent = 0;
    server_obj->server_clients->clients[found_slot].messages_received = 0;
    server_obj->server_clients->clients[found_slot].bytes_sent = 0;
    server_obj->server_clients->clients[found_slot].bytes_received = 0;
    server_obj->server_clients->clients[found_slot].client_state = MTB_WEBSOCKET_STATE_OPEN;
    server_obj->server_clients->clients[found_slot].is_active = true;
    server_obj->server_clients->active_client_count++;

    /* Return the assigned client_id (slot index) to caller */
    if( client_id != NULL )
    {
        *client_id = found_slot;
    }

    (void)cy_rtos_set_mutex( &(server_obj->server_clients->client_list_mutex) );

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "Client added to server list. Active clients: %d\n",
                          server_obj->server_clients->active_client_count );
    return CY_RSLT_SUCCESS;
}

cy_rslt_t websocket_server_remove_client( mtb_websocket_t server_handle, mtb_websocket_t client_handle )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    uint8_t i;
    bool client_found = false;
    mtb_websocket_object_t *server_obj = (mtb_websocket_object_t *)server_handle;

    if( !is_websocket_obj_valid(server_obj) || server_obj->server_clients == NULL || client_handle == NULL )
    {
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    result = cy_rtos_get_mutex( &(server_obj->server_clients->client_list_mutex), CY_RTOS_NEVER_TIMEOUT );
    if (result != CY_RSLT_SUCCESS)
    {
        return result;
    }

    /* Find and remove client from active list.
     * Preserve client_handle so that server_stop() or add_client() can
     * find and free the client_obj later. Only clear is_active. */
    for( i = 0; i < MTB_WEBSOCKET_MAX_CLIENTS_PER_SERVER; i++ )
    {
        if( server_obj->server_clients->clients[i].is_active &&
            server_obj->server_clients->clients[i].client_handle == client_handle )
        {
            server_obj->server_clients->clients[i].is_active = false;
            server_obj->server_clients->active_client_count--;
            client_found = true;
            break;
        }
    }

    (void)cy_rtos_set_mutex( &(server_obj->server_clients->client_list_mutex) );

    if( client_found )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "Client removed from server list. Active clients: %d\n",
                              server_obj->server_clients->active_client_count );
        return CY_RSLT_SUCCESS;
    }
    else
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Client not found in server list\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }
}

mtb_websocket_client_info_t* websocket_server_find_client( mtb_websocket_t server_handle, mtb_websocket_t client_handle )
{
    uint8_t i;
    mtb_websocket_client_info_t *found_client = NULL;
    mtb_websocket_object_t *server_obj = (mtb_websocket_object_t *)server_handle;

    if( !is_websocket_obj_valid( server_obj ) || server_obj->server_clients == NULL || client_handle == NULL )
    {
        return NULL;
    }

    /* Acquire mutex for thread-safe access */
    cy_rslt_t result = cy_rtos_get_mutex( &(server_obj->server_clients->client_list_mutex), CY_RTOS_NEVER_TIMEOUT );
    if( result != CY_RSLT_SUCCESS )
    {
        return NULL;
    }

    /* Find client */
    for( i = 0; i < MTB_WEBSOCKET_MAX_CLIENTS_PER_SERVER; i++ )
    {
        if( server_obj->server_clients->clients[i].is_active &&
            server_obj->server_clients->clients[i].client_handle == client_handle )
        {
            found_client = &server_obj->server_clients->clients[i];
            break;
        }
    }

    (void)cy_rtos_set_mutex( &(server_obj->server_clients->client_list_mutex) );
    return found_client;
}

/* Internal helper function - assumes client_list_mutex is already held by caller */
static mtb_websocket_client_info_t* websocket_server_find_client_locked(mtb_websocket_t server_handle, mtb_websocket_t client_handle)
{
    uint8_t i;
    mtb_websocket_object_t *server_obj = (mtb_websocket_object_t *)server_handle;

    if( !is_websocket_obj_valid( server_obj ) || server_obj->server_clients == NULL || client_handle == NULL )
    {
        return NULL;
    }

    /* Find client - assumes caller holds client_list_mutex */
    for( i = 0; i < MTB_WEBSOCKET_MAX_CLIENTS_PER_SERVER; i++ )
    {
        if( server_obj->server_clients->clients[i].is_active &&
            server_obj->server_clients->clients[i].client_handle == client_handle )
        {
            return &server_obj->server_clients->clients[i];
        }
    }

    return NULL;
}

cy_rslt_t websocket_server_cleanup_client_management( mtb_websocket_t server_handle )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    cy_rslt_t mutex_result = CY_RSLT_SUCCESS;
    mtb_websocket_object_t *server_obj = (mtb_websocket_object_t *)server_handle;

    if( !is_websocket_obj_valid( server_obj ) || server_obj->server_clients == NULL )
    {
        return CY_RSLT_SUCCESS; /* Already cleaned up */
    }

    /* Safety net: free any orphaned client objects left in inactive slots.
     * This handles the case where websocket_server_remove_client preserved
     * client_handle but neither server_stop nor add_client cleaned it up.
     * Must acquire client_list_mutex to prevent race with add_client's orphan cleanup. */
    mutex_result = cy_rtos_get_mutex( &(server_obj->server_clients->client_list_mutex), CY_RTOS_NEVER_TIMEOUT );
    if( mutex_result == CY_RSLT_SUCCESS )
    {
        for( uint8_t i = 0; i < MTB_WEBSOCKET_MAX_CLIENTS_PER_SERVER; i++ )
        {
            if( server_obj->server_clients->clients[i].client_handle != NULL )
            {
                mtb_websocket_object_t *orphan = (mtb_websocket_object_t *)server_obj->server_clients->clients[i].client_handle;
                if( is_websocket_obj_valid( (mtb_websocket_t)orphan ) && !orphan->is_being_deleted )
                {
                    orphan->is_being_deleted = true;
                    mtb_websocket_network_disconnect( &(orphan->network_context) );
                    if( orphan->client_event_context != NULL )
                    {
                        wslay_event_context_free( orphan->client_event_context );
                        orphan->client_event_context = NULL;
                    }
                    mtb_websocket_network_delete( &(orphan->network_context) );
                    cy_rslt_t orphan_deinit_result = cy_rtos_deinit_mutex( &(orphan->process_mutex) );
                    if( orphan_deinit_result != CY_RSLT_SUCCESS )
                    {
                        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to deinit orphan process mutex: [0x%X]\n", (unsigned int)orphan_deinit_result );
                    }
                    orphan->websocket_magic_header = 0;
                    orphan->websocket_magic_footer = 0;
                    free( orphan );
                }
                server_obj->server_clients->clients[i].client_handle = NULL;
            }
        }
        (void)cy_rtos_set_mutex( &(server_obj->server_clients->client_list_mutex) );
    }
    else
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to acquire client_list_mutex for safety net cleanup: [0x%X]\n", (unsigned int)mutex_result );
    }

    result = cy_rtos_deinit_mutex( &(server_obj->server_clients->client_list_mutex) );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to deinit client list mutex: [0x%X]\n", (unsigned int)result);
    }

    free( server_obj->server_clients );
    server_obj->server_clients = NULL;

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Server client management cleaned up\n" );
    return result;
}

cy_rslt_t websocket_notify_client_accepted( mtb_websocket_t server_handle, mtb_websocket_t client_handle, mtb_websocket_sockaddr_t *client_address, uint8_t client_id )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_callback_event_t event;

    event.socket_event = MTB_WEBSOCKET_SOCKET_EVENT_CLIENT_ACCEPTED;
    event.websocket_handle = server_handle;
    event.client_info.client_handle = client_handle;
    event.client_info.client_id = client_id;

    if( client_address != NULL )
    {
        memcpy( &event.client_info.client_address, client_address, sizeof( mtb_websocket_sockaddr_t ) );
    }

    result = cy_rtos_put_queue( &websocket_event_queue, (void *)&event, MTB_WEBSOCKET_EVENT_QUEUE_TIMEOUT_IN_MSEC, false );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to queue client accepted event: [0x%X]\n", (unsigned int)result );
    }

    return result;
}

cy_rslt_t websocket_notify_client_message( mtb_websocket_t server_handle, mtb_websocket_t client_handle, uint8_t *data, size_t length, mtb_websocket_msg_type_t msg_type )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_callback_event_t event;

    event.socket_event = MTB_WEBSOCKET_SOCKET_EVENT_CLIENT_MESSAGE;
    event.websocket_handle = server_handle;
    event.client_message_info.client_handle = client_handle;
    event.client_message_info.message_data = data;
    event.client_message_info.message_length = length;
    event.client_message_info.message_type = msg_type;

    result = cy_rtos_put_queue( &websocket_event_queue, (void *)&event, MTB_WEBSOCKET_EVENT_QUEUE_TIMEOUT_IN_MSEC, false );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to queue client message event: [0x%X]\n", (unsigned int)result );
    }

    return result;
}

/******************************************************
 *              Server API Functions
 ******************************************************/

cy_rslt_t mtb_websocket_get_connected_clients( mtb_websocket_t server_handle, mtb_websocket_t *client_list, uint8_t *count )
{
    mtb_websocket_object_t *server_obj = NULL;
    cy_rslt_t result = CY_RSLT_SUCCESS;
    uint8_t i, list_index = 0;

    if( (server_handle == NULL) || (client_list == NULL) || (count == NULL) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_get_connected_clients()\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    server_obj = websocket_get_object_safe( server_handle );
    if( server_obj == NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid server handle\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    if( server_obj->role != MTB_WEBSOCKET_SERVER || server_obj->server_clients == NULL )
    {
        websocket_release_object_safe( server_handle );
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Handle is not a server or client management not initialized\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    result = cy_rtos_get_mutex( &(server_obj->server_clients->client_list_mutex), CY_RTOS_NEVER_TIMEOUT );
    if( result != CY_RSLT_SUCCESS )
    {
        websocket_release_object_safe( server_handle );
        return result;
    }

    /* Copy active client handles to list */
    for( i = 0; i < MTB_WEBSOCKET_MAX_CLIENTS_PER_SERVER && list_index < *count; i++ )
    {
        if( server_obj->server_clients->clients[i].is_active )
        {
            client_list[list_index] = server_obj->server_clients->clients[i].client_handle;
            list_index++;
        }
    }

    *count = list_index;

    (void)cy_rtos_set_mutex( &(server_obj->server_clients->client_list_mutex) );
    websocket_release_object_safe( server_handle );

    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Retrieved %d connected clients\n", *count);
    return CY_RSLT_SUCCESS;
}

cy_rslt_t mtb_websocket_disconnect_client( mtb_websocket_t server_handle, mtb_websocket_t client_handle )
{
    mtb_websocket_object_t *server_obj = NULL;
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_client_info_t *client_info = NULL;

    if( (server_handle == NULL) || (client_handle == NULL) )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_disconnect_client()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    server_obj = websocket_get_object_safe( server_handle );
    if( server_obj == NULL )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid server handle\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    if( server_obj->role != MTB_WEBSOCKET_SERVER || server_obj->server_clients == NULL )
    {
        websocket_release_object_safe( server_handle );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Handle is not a server or client management not initialized\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    result = cy_rtos_get_mutex( &(server_obj->server_clients->client_list_mutex), CY_RTOS_NEVER_TIMEOUT );
    if( result != CY_RSLT_SUCCESS )
    {
        websocket_release_object_safe( server_handle );
        return result;
    }

    client_info = websocket_server_find_client_locked( server_handle, client_handle );
    if( client_info == NULL )
    {
        (void)cy_rtos_set_mutex( &(server_obj->server_clients->client_list_mutex) );
        websocket_release_object_safe( server_handle );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Client not found in server list\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    mtb_websocket_object_t *client_obj = (mtb_websocket_object_t *)client_handle;

    /* Guard against double-free if client is already being deleted */
    if( client_obj->is_being_deleted )
    {
        (void)cy_rtos_set_mutex( &(server_obj->server_clients->client_list_mutex) );
        websocket_release_object_safe( server_handle );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Client is already being deleted\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    /* Mark as being deleted to prevent concurrent cleanup */
    client_obj->is_being_deleted = true;

    /* Null out client_handle in the list entry BEFORE freeing to prevent dangling pointers */
    for( uint8_t i = 0; i < MTB_WEBSOCKET_MAX_CLIENTS_PER_SERVER; i++ )
    {
        if( server_obj->server_clients->clients[i].is_active &&
            server_obj->server_clients->clients[i].client_handle == client_handle )
        {
            server_obj->server_clients->clients[i].client_handle = NULL;
            server_obj->server_clients->clients[i].is_active = false;
            memset( &server_obj->server_clients->clients[i], 0, sizeof(mtb_websocket_client_info_t) );
            server_obj->server_clients->active_client_count--;
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "Client removed from server list. Active clients: %d\n",
                                  server_obj->server_clients->active_client_count );
            break;
        }
    }

    /* Disconnect at network level directly; mtb_websocket_disconnect() uses
     * websocket_get_object_safe() which is blocked by is_being_deleted flag. */
    mtb_websocket_network_disconnect( &(client_obj->network_context) );

    /* Clean up client resources */

    /* Free WSLAY context */
    if( client_obj->client_event_context != NULL )
    {
        wslay_event_context_free( client_obj->client_event_context );
        client_obj->client_event_context = NULL;
    }

    /* Delete client's network context (socket handle) */
    mtb_websocket_network_delete( &(client_obj->network_context) );

    /* Deinit client's process mutex */
    cy_rtos_deinit_mutex( &(client_obj->process_mutex) );

    /* Clear magic numbers to invalidate the object */
    client_obj->websocket_magic_header = 0;
    client_obj->websocket_magic_footer = 0;

    /* Free the client object */
    free( client_obj );
    client_obj = NULL;

    (void)cy_rtos_set_mutex( &(server_obj->server_clients->client_list_mutex) );
    websocket_release_object_safe(server_handle);

    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_INFO, "Client disconnected from server\n");
    return result;
}

cy_rslt_t mtb_websocket_send_to_client( mtb_websocket_t client_handle, mtb_websocket_msg_type_t msg_type, const void *buf, size_t size )
{
    /* This is essentially the same as the regular send function but with client-specific context */
    return mtb_websocket_send( client_handle, msg_type, buf, size );
}

cy_rslt_t mtb_websocket_broadcast_to_all( mtb_websocket_t server_handle, mtb_websocket_msg_type_t msg_type, const void *buf, size_t size )
{
    mtb_websocket_object_t *server_obj = NULL;
    cy_rslt_t result = CY_RSLT_SUCCESS;
    cy_rslt_t send_result = CY_RSLT_SUCCESS;
    uint8_t i, successful_sends = 0;
    mtb_websocket_callback_event_t event;

    if( (server_handle == NULL) || (buf == NULL) || (size == 0) )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_broadcast_to_all()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    server_obj = websocket_get_object_safe( server_handle );
    if( server_obj == NULL )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid server handle\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    if( server_obj->role != MTB_WEBSOCKET_SERVER || server_obj->server_clients == NULL )
    {
        websocket_release_object_safe(server_handle);
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Handle is not a server or client management not initialized\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    result = cy_rtos_get_mutex(&(server_obj->server_clients->client_list_mutex), CY_RTOS_NEVER_TIMEOUT);
    if( result != CY_RSLT_SUCCESS )
    {
        websocket_release_object_safe(server_handle);
        return result;
    }

    /* Create safe copy of active client handles to avoid holding mutex during send operations */
    mtb_websocket_t active_clients[MTB_WEBSOCKET_MAX_CLIENTS_PER_SERVER];
    uint8_t active_count = 0;

    for( i = 0; i < MTB_WEBSOCKET_MAX_CLIENTS_PER_SERVER; i++ )
    {
        if( server_obj->server_clients->clients[i].is_active )
        {
            active_clients[active_count] = server_obj->server_clients->clients[i].client_handle;
            active_count++;
        }
    }

    (void)cy_rtos_set_mutex( &(server_obj->server_clients->client_list_mutex) );

    /* Send to all active clients without holding mutex */
    for( i = 0; i < active_count; i++ )
    {
        send_result = mtb_websocket_send( active_clients[i], msg_type, buf, size );
        if( send_result == CY_RSLT_SUCCESS )
        {
            successful_sends++;

            /* Update client stats - re-acquire mutex for thread-safe stats update */
            result = cy_rtos_get_mutex( &(server_obj->server_clients->client_list_mutex), CY_RTOS_NEVER_TIMEOUT );
            if( result == CY_RSLT_SUCCESS )
            {
                /* Find client and update stats */
                for( uint8_t j = 0; j < MTB_WEBSOCKET_MAX_CLIENTS_PER_SERVER; j++ )
                {
                    if( server_obj->server_clients->clients[j].is_active &&
                        server_obj->server_clients->clients[j].client_handle == active_clients[i])
                    {
                        server_obj->server_clients->clients[j].messages_sent++;
                        server_obj->server_clients->clients[j].bytes_sent += size;
                        break;
                    }
                }
                (void)cy_rtos_set_mutex( &(server_obj->server_clients->client_list_mutex) );
            }
        }
        else
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to send to client %d: [0x%X]\n", i, (unsigned int)send_result );
        }
    }
    websocket_release_object_safe( server_handle );

    /* Notify broadcast completion */
    event.socket_event = MTB_WEBSOCKET_SOCKET_EVENT_BROADCAST_COMPLETE;
    event.websocket_handle = server_handle;
    event.broadcast_info.clients_count = successful_sends;
    event.broadcast_info.broadcast_result = (successful_sends > 0) ? CY_RSLT_SUCCESS : MTB_RSLT_MODULE_WEBSOCKET_ERROR;

    result = cy_rtos_put_queue( &websocket_event_queue, (void *)&event, MTB_WEBSOCKET_EVENT_QUEUE_TIMEOUT_IN_MSEC, false );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to queue broadcast completion event: [0x%X]\n", (unsigned int)result );
    }

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "Broadcast completed. Sent to %d clients\n", successful_sends );
    return (successful_sends > 0) ? CY_RSLT_SUCCESS : MTB_RSLT_MODULE_WEBSOCKET_ERROR;
}

cy_rslt_t mtb_websocket_broadcast_to_group( mtb_websocket_t server_handle, mtb_websocket_t *client_list, uint8_t count, mtb_websocket_msg_type_t msg_type, const void *buf, size_t size )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    cy_rslt_t send_result = CY_RSLT_SUCCESS;
    uint8_t i, successful_sends = 0;
    mtb_websocket_callback_event_t event;

    if( (server_handle == NULL) || (client_list == NULL) || (count == 0) || (buf == NULL) || (size == 0) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_broadcast_to_group()\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    /* Send to specified clients */
    for( i = 0; i < count; i++ )
    {
        if( client_list[i] != NULL )
        {
            send_result = mtb_websocket_send( client_list[i], msg_type, buf, size );
            if( send_result == CY_RSLT_SUCCESS )
            {
                successful_sends++;
            }
            else
            {
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to send to client %d in group: [0x%X]\n", i, (unsigned int)send_result );
            }
        }
    }

    /* Notify broadcast completion */
    event.socket_event = MTB_WEBSOCKET_SOCKET_EVENT_BROADCAST_COMPLETE;
    event.websocket_handle = server_handle;
    event.broadcast_info.clients_count = successful_sends;
    event.broadcast_info.broadcast_result = (successful_sends > 0) ? CY_RSLT_SUCCESS : MTB_RSLT_MODULE_WEBSOCKET_ERROR;

    result = cy_rtos_put_queue( &websocket_event_queue, (void *)&event, MTB_WEBSOCKET_EVENT_QUEUE_TIMEOUT_IN_MSEC, false );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to queue group broadcast completion event: [0x%X]\n", (unsigned int)result );
    }

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "Group broadcast completed. Sent to %d/%d clients\n", successful_sends, count );
    return (successful_sends > 0) ? CY_RSLT_SUCCESS : MTB_RSLT_MODULE_WEBSOCKET_ERROR;
}

cy_rslt_t mtb_websocket_get_client_info( mtb_websocket_t server_handle, mtb_websocket_t client_handle, mtb_websocket_client_info_t *info )
{
    mtb_websocket_object_t *server_obj = NULL;
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_client_info_t *client_info = NULL;

    if( (server_handle == NULL) || (client_handle == NULL) || (info == NULL) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_get_client_info()\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    server_obj = websocket_get_object_safe( server_handle );
    if( server_obj == NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid server handle\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    if( server_obj->role != MTB_WEBSOCKET_SERVER || server_obj->server_clients == NULL )
    {
        websocket_release_object_safe( server_handle );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Handle is not a server or client management not initialized\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    result = cy_rtos_get_mutex( &(server_obj->server_clients->client_list_mutex), CY_RTOS_NEVER_TIMEOUT );
    if( result != CY_RSLT_SUCCESS )
    {
        websocket_release_object_safe( server_handle );
        return result;
    }

    client_info = websocket_server_find_client_locked( server_obj, client_handle );
    if (client_info == NULL)
    {
        (void)cy_rtos_set_mutex( &(server_obj->server_clients->client_list_mutex) );
        websocket_release_object_safe( server_handle );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Client not found in server list\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    /* Copy client info */
    memcpy( info, client_info, sizeof( mtb_websocket_client_info_t ) );

    (void)cy_rtos_set_mutex( &(server_obj->server_clients->client_list_mutex) );
    websocket_release_object_safe( server_handle );

    return CY_RSLT_SUCCESS;
}

cy_rslt_t mtb_websocket_get_client_address( mtb_websocket_t server_handle, mtb_websocket_t client_handle, mtb_websocket_sockaddr_t *address )
{
    mtb_websocket_object_t *server_obj = NULL;
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_client_info_t *client_info = NULL;

    if( (server_handle == NULL) || (client_handle == NULL) || (address == NULL) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_get_client_address()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    server_obj = websocket_get_object_safe(server_handle);
    if( server_obj == NULL )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid server handle\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    if( server_obj->role != MTB_WEBSOCKET_SERVER || server_obj->server_clients == NULL )
    {
        websocket_release_object_safe( server_handle );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Handle is not a server or client management not initialized\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    result = cy_rtos_get_mutex( &(server_obj->server_clients->client_list_mutex), CY_RTOS_NEVER_TIMEOUT );
    if( result != CY_RSLT_SUCCESS )
    {
        websocket_release_object_safe( server_handle);
        return result;
    }

    client_info = websocket_server_find_client_locked( server_obj, client_handle );
    if( client_info == NULL )
    {
        (void)cy_rtos_set_mutex( &(server_obj->server_clients->client_list_mutex) );
        websocket_release_object_safe( server_handle );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Client not found in server list\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    /* Copy client address */
    memcpy( address, &client_info->client_address, sizeof( mtb_websocket_sockaddr_t ) );

    (void)cy_rtos_set_mutex( &(server_obj->server_clients->client_list_mutex) );
    websocket_release_object_safe( server_handle );

    return CY_RSLT_SUCCESS;
}

#if defined(__cplusplus)
}
#endif
