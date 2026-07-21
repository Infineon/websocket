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

/** @file mtb_websocket_client.c
 *  WebSocket client implementation
 */

#include "mtb_websocket_internal.h"

#if defined(__cplusplus)
extern "C" {
#endif

/******************************************************
 *              Client Management
 ******************************************************/

cy_rslt_t mtb_websocket_create_client( mtb_websocket_ssl_credentials_t *security,
                                      mtb_websocket_t *websocket_handle )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_object_t *websocket_obj = NULL;
    uint8_t slot_index;
    bool slot_found = false;

    if( websocket_handle == NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_create_client()..!\n" );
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

    /* Check client handle count limit */
    if( websocket_client_handle_count >= MTB_MAX_NUM_OF_WEBSOCKET_CLIENTS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Number of created websocket client objects exceeds %d..!\n", MTB_MAX_NUM_OF_WEBSOCKET_CLIENTS );
        (void)cy_rtos_set_mutex( &websocket_db_mutex );
        return MTB_RSLT_MODULE_WEBSOCKET_CREATE_FAIL;
    }

    websocket_obj = (mtb_websocket_object_t *)malloc( sizeof( mtb_websocket_object_t ) );
    if( websocket_obj == NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Memory not available to create WebSocket client object..!\n" );
        (void)cy_rtos_set_mutex( &websocket_db_mutex );
        return MTB_RSLT_MODULE_WEBSOCKET_NOMEM;
    }
    else
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "WebSocket client object memory allocated successfully\n" );
    }

    memset( websocket_obj, 0x00, sizeof( mtb_websocket_object_t ) );

    websocket_obj->role = MTB_WEBSOCKET_CLIENT;
    websocket_obj->state = MTB_WEBSOCKET_STATE_INIT;
    websocket_obj->ref_count = 0;
    websocket_obj->is_being_deleted = false;
    websocket_obj->server_clients = NULL;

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

    result = cy_rtos_init_mutex2( &(websocket_obj->process_mutex), true );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_rtos_init_mutex2 failed with Error : [0x%X] \n", (unsigned int)result );
        free( websocket_obj );
        (void)cy_rtos_set_mutex( &websocket_db_mutex );
        return result;
    }

    /* Find available slot in client database */
    slot_index = 0;
    while( slot_index < MTB_MAX_NUM_OF_WEBSOCKET_CLIENTS )
    {
        if( websocket_client_handle_database[slot_index].websocket_obj == NULL )
        {
            slot_found = true;
            break;
        }
        slot_index++;
    }

    if( slot_found == false )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "No available slots in client database\n" );
        free( websocket_obj );
        (void)cy_rtos_set_mutex( &websocket_db_mutex );
        return MTB_RSLT_MODULE_WEBSOCKET_CREATE_FAIL;
    }

    websocket_obj->websocket_magic_header = MTB_WEBSOCKET_MAGIC_HEADER;
    websocket_obj->websocket_magic_footer = MTB_WEBSOCKET_MAGIC_FOOTER;
    *websocket_handle = (void *)websocket_obj;

    websocket_client_handle_database[slot_index].websocket_obj = websocket_obj;
    websocket_client_handle_database[slot_index].network_context = &(websocket_obj->network_context);
    websocket_client_handle_count++;

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "WebSocket client registered in database at slot %d (total clients: %d)\n",
                          slot_index, websocket_client_handle_count );

    result = cy_rtos_set_mutex( &websocket_db_mutex );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_rtos_set_mutex failed with Error : [0x%X] \n", (unsigned int)result );
    }
    else
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "WebSocket database mutex released successfully\n" );
    }
    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "WebSocket client object created successfully..\n" );
    return result;
}

/******************************************************
 *              Client Handshake
 ******************************************************/

static cy_rslt_t websocket_perform_httphandshake( mtb_websocket_t websocket_handle )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_object_t *websocket_obj = NULL;
    char websocket_key[MTB_WEBSOCKET_BASE64_KEY_LENGTH + 1];
    char http_request[MTB_WEBSOCKET_HTTP_REQUEST_MAX_SIZE];
    char http_response[MTB_WEBSOCKET_HTTP_RESPONSE_MAX_SIZE];
    int32_t bytes_sent, bytes_received;
    char expected_accept[MTB_WEBSOCKET_ACCEPT_KEY_LENGTH + 1];

    /* HTTP handshake receive variables */
    int32_t total_received = 0;
    int32_t attempts = 0;
    const int32_t max_attempts = 10;
    const int32_t delay_ms = 100;

    if( websocket_handle == NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid websocket handle for handshake\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    websocket_obj = (mtb_websocket_object_t *)websocket_handle;

    if( !is_websocket_obj_valid( websocket_handle ) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid websocket object for handshake\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_INVALID_HANDLE;
    }

    /* Generate WebSocket key */
    websocket_generate_key( websocket_key );

    /* Calculate expected accept key using WebSocket key + GUID per RFC 6455 */
    websocket_calculate_accept_key( websocket_key, expected_accept );

    /* Determine the correct protocol scheme based on SSL configuration */
    const char* protocol_scheme = (websocket_obj->network_context.is_secured) ? "https" : "http";

    /* Construct HTTP upgrade request */
    snprintf( http_request, sizeof( http_request ),
        "GET / HTTP/1.1\r\n"
        "Host: %s:%d\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Origin: %s://%s:%d\r\n"
        "User-Agent: ModusToolbox-WebSocket-Client/1.0\r\n"
        "\r\n",
        websocket_obj->server_info.host_name,
        websocket_obj->server_info.port,
        websocket_key,
        protocol_scheme,
        websocket_obj->server_info.host_name,
        websocket_obj->server_info.port);

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "\nSending WebSocket handshake request (%d bytes):\n%s", (int)strlen( http_request ), http_request );

    /* Send HTTP upgrade request */
    bytes_sent = mtb_websocket_network_send( &(websocket_obj->network_context),
                                          (uint8_t*)http_request,
                                          strlen( http_request ) );

    if( bytes_sent < 0 )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to send WebSocket handshake request: %d\n", bytes_sent );
        return MTB_RSLT_MODULE_WEBSOCKET_HANDSHAKE_FAILED;
    }
    else if( bytes_sent != (int32_t)strlen( http_request ) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Partial handshake request sent: %d/%d bytes\n", bytes_sent, (int)strlen( http_request ) );
    }

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "\nHandshake request sent successfully (%d bytes)\n", bytes_sent );

    /* Small delay to allow server to process the request */
    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Waiting 200ms for server response...\n" );
    cy_rtos_delay_milliseconds( 200 );

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Starting handshake response reception...\n" );

    /* Receive HTTP response - may need multiple attempts for SSL */
    memset( http_response, 0, sizeof( http_response ) );

    while( total_received < sizeof( http_response ) - 1 && attempts < max_attempts )
    {
        bytes_received = mtb_websocket_network_receive( &(websocket_obj->network_context),
                                                     (uint8_t*)(http_response + total_received),
                                                     sizeof( http_response ) - total_received - 1 );

        if( bytes_received > 0 )
        {
            total_received += bytes_received;
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Received %d bytes (total: %d)\n", bytes_received, total_received );

            /* Check if we have received the complete response (ends with \r\n\r\n) */
            if( strstr( http_response, "\r\n\r\n" ) != NULL )
            {
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Complete handshake response received\n" );
                break;
            }
        }
        else if( bytes_received == 0 )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "No data available, attempt %d/%d\n", attempts + 1, max_attempts );
        }
        else
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Network receive error: %d, attempt %d/%d\n", bytes_received, attempts + 1, max_attempts );
        }

        attempts++;
        if( attempts < max_attempts )
        {
            cy_rtos_delay_milliseconds( delay_ms );
        }
    }

    if( total_received <= 0 )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to receive WebSocket handshake response after %d attempts\n", attempts );
        return MTB_RSLT_MODULE_WEBSOCKET_HANDSHAKE_FAILED;
    }

    http_response[total_received] = '\0';
    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "\nReceived WebSocket handshake response (%d bytes):\n%s\n", total_received, http_response );

    /* Validate the response */
    result = websocket_validate_response( http_response, expected_accept );
    if( result != CY_RSLT_SUCCESS )
    {
        return result;
    }

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "\nWebSocket handshake completed successfully\n" );
    return CY_RSLT_SUCCESS;
}

/******************************************************
 *              Client Connection
 ******************************************************/

cy_rslt_t mtb_websocket_connect( mtb_websocket_t websocket_handle, mtb_websocket_server_info_t *connect_info )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    int wslay_result = 0;
    mtb_websocket_object_t *websocket_obj = NULL;
    mtb_websocket_nw_server_info_t server_info;
    mtb_websocket_nw_callback_t disconnect_callback;
    mtb_websocket_nw_callback_t receive_callback;
    mtb_websocket_nw_ssl_credentials_t *ssl_credentials = NULL;

    if( (websocket_handle == NULL) || (connect_info == NULL) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_connect()..!\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    websocket_obj = (mtb_websocket_object_t *)websocket_handle;

    if( !is_websocket_obj_valid( websocket_obj ) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid WebSocket handle..!\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_INVALID_HANDLE;
    }

    result = cy_rtos_get_mutex( &(websocket_obj->process_mutex), 10000 ); /* 10 second timeout */
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to get process mutex for connect operation: [0x%X] \n", (unsigned int)result );
        return result;
    }

    if( websocket_obj->state != MTB_WEBSOCKET_STATE_INIT && websocket_obj->state != MTB_WEBSOCKET_STATE_CLOSED )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "WebSocket not in valid state for connect operation. Current state: %d \n", websocket_obj->state );
        (void)cy_rtos_set_mutex( &(websocket_obj->process_mutex) );
        return MTB_RSLT_MODULE_WEBSOCKET_ERROR;
    }

    server_info.host_name = connect_info->hostname;
    server_info.port = connect_info->port;

    /* Store server info in websocket object for handshake */
    websocket_obj->server_info.host_name = connect_info->hostname;
    websocket_obj->server_info.port = connect_info->port;

    disconnect_callback.cbf = websocket_network_disconnect_callback_client;
    disconnect_callback.user_data = (void *)websocket_obj;

    receive_callback.cbf = websocket_network_receive_callback_client;
    receive_callback.user_data = (void *)websocket_obj;

    if( websocket_obj->security.root_ca != NULL )
    {
        ssl_credentials = &(websocket_obj->security);
    }

    /* Update state directly - no need to notify user about internal CONNECTING state */
    websocket_obj->state = MTB_WEBSOCKET_STATE_CONNECTING;
    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "WebSocket state updated to CONNECTING\n" );

    /* Create network connection without receive callback initially to prevent consuming handshake response */
    result = mtb_websocket_network_create( &(websocket_obj->network_context), &server_info, ssl_credentials, &disconnect_callback, NULL, false );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "mtb_websocket_network_create failed with Error : [0x%X] \n", (unsigned int)result );
        websocket_obj->state = MTB_WEBSOCKET_STATE_CLOSED;
        (void)cy_rtos_set_mutex( &(websocket_obj->process_mutex) );
        return result;
    }
    else
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Network context created successfully\n" );
    }

    result = mtb_websocket_network_connect( &(websocket_obj->network_context), MTB_WEBSOCKET_MESSAGE_SEND_TIMEOUT_MS, MTB_WEBSOCKET_MESSAGE_RECEIVE_TIMEOUT_MS );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "mtb_websocket_network_connect failed with Error : [0x%X] \n", (unsigned int)result );
        websocket_obj->state = MTB_WEBSOCKET_STATE_CLOSED;
        (void)cy_rtos_set_mutex( &(websocket_obj->process_mutex) );
        (void)mtb_websocket_network_delete( &(websocket_obj->network_context) );
        return result;
    }
    else
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "Network connection established successfully\n" );
    }

    /* Network connection established, set state to HANDSHAKE - internal transition */
    websocket_obj->state = MTB_WEBSOCKET_STATE_HANDSHAKE;
    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "WebSocket state updated to HANDSHAKE\n" );

    /* Perform WebSocket handshake */
    result = websocket_perform_httphandshake( websocket_handle );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "websocket_perform_httphandshake failed with Error : [0x%X] \n", (unsigned int)result );
        websocket_obj->state = MTB_WEBSOCKET_STATE_CLOSED;
        (void)cy_rtos_set_mutex( &(websocket_obj->process_mutex) );
        (void)mtb_websocket_network_delete( &(websocket_obj->network_context) );
        return result;
    }
    else
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "WebSocket handshake completed successfully\n" );
    }

    /* Initialize wslay client event context after successful handshake */
    wslay_result = wslay_event_context_client_init( &(websocket_obj->client_event_context),
                                                        &ws_client_callbacks,
                                                        websocket_handle );
    if( wslay_result != 0 )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "wslay_event_context_client_init failed with Error : [%d] \n", wslay_result );
        websocket_obj->state = MTB_WEBSOCKET_STATE_CLOSED;
        (void)cy_rtos_set_mutex( &(websocket_obj->process_mutex) );
        (void)mtb_websocket_network_delete( &(websocket_obj->network_context) );
        return MTB_RSLT_MODULE_WEBSOCKET_ERROR;
    }
    else
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "wslay client context initialized successfully\n" );

        /* Register network receive callback now that handshake is complete */
        result = mtb_websocket_network_register_receive_callback( &(websocket_obj->network_context), &receive_callback );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to register network receive callback: [0x%X] \n", (unsigned int)result );
        }
        else
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Network receive callback registered successfully\n" );
        }
    }

    websocket_notify_state_change( websocket_handle, MTB_WEBSOCKET_STATE_OPEN );

    (void)cy_rtos_set_mutex( &(websocket_obj->process_mutex) );

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "WebSocket transitioned to OPEN state - ready for data exchange\n" );
    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "WebSocket connection successful\n" );
    return result;
}

#if defined(__cplusplus)
}
#endif
