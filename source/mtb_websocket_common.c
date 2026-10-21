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

/** @file mtb_websocket_common.c
 *  Common functionality shared between WebSocket client and server
 */

#include "mtb_websocket_internal.h"

/* Network Port layer headers. */
#include "mtb_websocket_network.h"

#ifdef COMPONENT_MBEDTLS
#include "entropy_poll.h"
#include "psa/crypto.h"
#endif
#ifdef COMPONENT_NETXSECURE
#include "nx_user.h"
#endif

#if defined(__cplusplus)
extern "C" {
#endif

/******************************************************
 *                Static Variables
 ******************************************************/
mtb_websocket_data_base_t websocket_client_handle_database[MTB_MAX_NUM_OF_WEBSOCKET_CLIENTS];
mtb_websocket_object_t    *websocket_server_instance = NULL;
uint8_t                   websocket_client_handle_count = 0;
bool                      websocket_server_created = false;
cy_mutex_t                websocket_db_mutex;
bool                      websocket_lib_init_status = false;
bool                      websocket_db_mutex_init_status = false;
cy_thread_t               websocket_event_process_thread = NULL;
cy_queue_t                websocket_event_queue;

#define MTB_WEBSOCKET_MUTEX_MAX_RETRIES      5
#define MTB_WEBSOCKET_BACKOFF_BASE_MS        2   /* Backoff: 2, 4, 8, 16, 32ms */

#if MTB_WEBSOCKET_ENABLE_STATISTICS
/* Global frame statistics - in production, this could be per-connection */
mtb_websocket_frame_stats_t websocket_frame_stats = {0};
#endif

cy_rslt_t mtb_websocket_get_random_bytes( void* buffer, size_t buffer_length, size_t* output_length )
{
#ifdef COMPONENT_MBEDTLS
    int result = 0;
    size_t length;

    if( buffer == NULL || buffer_length == 0 || output_length == NULL )
    {
        return MTB_RSLT_MODULE_WEBSOCKET_ERROR;
    }

#ifdef IFX_TF_PSA
    result =  mbedtls_psa_external_get_random(NULL, (unsigned char*)buffer, buffer_length, &length);
#else
    result = mbedtls_hardware_poll(NULL, (unsigned char*)buffer, buffer_length, &length);
#endif
    if(result != 0)
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Entropy poll failed \r\n");
        return MTB_RSLT_MODULE_WEBSOCKET_ERROR;
    }

    *output_length = length;
#endif
#ifdef COMPONENT_NETXSECURE
    uint32_t random_value;
    uint16_t i;
    uint16_t loop_len;
    uint8_t  *pBuf = (uint8_t*)buffer;
    if( buffer == NULL || buffer_length == 0 || output_length == NULL )
    {
        return MTB_RSLT_MODULE_WEBSOCKET_ERROR;
    }

    /* Calculate number of full 4-byte chunks */
    loop_len = (buffer_length / 4) * 4;

    /* Fill 4-byte chunks */
    for( i=0; i < loop_len; i += 4)
    {
        random_value = (uint32_t)NX_RAND();

        pBuf[i]   = (uint8_t)(random_value);
        pBuf[i+1] = (uint8_t)(random_value >> 8);
        pBuf[i+2] = (uint8_t)(random_value >> 16);
        pBuf[i+3] = (uint8_t)(random_value >> 24);
    }
    /* Fill remaining bytes (0-3 bytes) */
    for( ; i < buffer_length; i++ )
    {
        pBuf[i] = (uint8_t)NX_RAND();
    }
    *output_length = buffer_length;
#endif
    return CY_RSLT_SUCCESS;
}

/******************************************************
 *                WSLAY Callbacks
 ******************************************************/

int websocket_genmask_callback( wslay_event_context_ptr ctx, uint8_t *buf, size_t len,
                     void *user_data )
{
    cy_rslt_t result;
    size_t out_len = 0;

    (void)ctx;

    result = mtb_websocket_get_random_bytes( buf, len, &out_len );
    if( result == CY_RSLT_SUCCESS && out_len == len )
    {
        return 0;
    }
    else
    {
        return -1;
    }
}

ssize_t websocket_send_callback( wslay_event_context_ptr ctx, const uint8_t *data,
                      size_t len, int flags, void *user_data )
{
    mtb_websocket_object_t *websocket_obj = (mtb_websocket_object_t *)user_data;
    int32_t r = mtb_websocket_network_send( &(websocket_obj->network_context), data, len );
    if( r == -1 )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Network send error\n" );
        /* Network error occurred */
        wslay_event_set_error( ctx, WSLAY_ERR_CALLBACK_FAILURE );
        return -1;
    }
    else if( r == 0 )
    {
        /* No data sent - socket would block */
        /* For non-blocking sockets, this indicates WOULDBLOCK */
        wslay_event_set_error( ctx, WSLAY_ERR_WOULDBLOCK );
        return -1;
    }

    /* Return number of bytes sent */
    return (ssize_t)r;
}

ssize_t websocket_receive_callback( wslay_event_context_ptr ctx, uint8_t *data, size_t len,
                      int flags, void *user_data )
{
    int32_t received_bytes = 0;
    mtb_websocket_object_t *websocket_obj = (mtb_websocket_object_t *)user_data;

    /* Clear the buffer to prevent corruption from previous data */
    memset( data, 0x00, len );

    received_bytes = mtb_websocket_network_receive( &(websocket_obj->network_context), data, len );
    if( received_bytes == -1 )
    {
        /* Network error occurred */
        wslay_event_set_error( ctx, WSLAY_ERR_CALLBACK_FAILURE );
        return -1;
    }
    else if( received_bytes == 0 )
    {
        /* No data available or connection closed - let wslay handle it */
        /* For non-blocking sockets, this indicates WOULDBLOCK */
        wslay_event_set_error( ctx, WSLAY_ERR_WOULDBLOCK );
        return -1;
    }

    /* Return number of bytes received */
    return (ssize_t)received_bytes;
}

/*
 * Callback function invoked by wslay_event_recv() when a new frame
 * starts to be received. This callback function is only invoked once
 * for each frame.
 */
void websocket_frame_receive_start_callback( wslay_event_context_ptr ctx,
    const struct wslay_event_on_frame_recv_start_arg *arg, void *user_data )
{
    mtb_websocket_object_t *websocket_obj = (mtb_websocket_object_t *)user_data;
    const char *frame_type_str = "UNKNOWN";

    (void)ctx;
    (void)frame_type_str;

    if( !is_websocket_obj_valid( websocket_obj ) || arg == NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid parameters in websocket_frame_receive_start_callback\n" );
        return;
    }

#if MTB_WEBSOCKET_ENABLE_STATISTICS
    /* Initialize frame tracking for new frame */
    websocket_frame_stats.current_frame_bytes = 0;
    websocket_frame_stats.current_frame_chunks = 0;
    websocket_frame_stats.current_frame_opcode = arg->opcode;
    websocket_frame_stats.frame_in_progress = true;
    websocket_frame_stats.total_frames_received++;

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG,
        "\n[STATS] Frame started - Total frames: %u, Expected payload: %u bytes\n",
        (unsigned int)websocket_frame_stats.total_frames_received, (unsigned int)arg->payload_length );
#endif

    /* Determine frame type string for logging */
    switch( arg->opcode )
    {
        case WSLAY_CONTINUATION_FRAME:
            frame_type_str = "CONTINUATION";
            break;
        case WSLAY_TEXT_FRAME:
            frame_type_str = "TEXT";
            break;
        case WSLAY_BINARY_FRAME:
            frame_type_str = "BINARY";
            break;
        case WSLAY_CONNECTION_CLOSE:
            frame_type_str = "CLOSE";
            break;
        case WSLAY_PING:
            frame_type_str = "PING";
            break;
        case WSLAY_PONG:
            frame_type_str = "PONG";
            break;
        default:
            frame_type_str = "UNKNOWN";
            break;
    }

    /* Log frame reception start with different detail levels for server/client */
    if( websocket_obj->role == MTB_WEBSOCKET_SERVER )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG,
            "[SERVER] Frame started - Type: %s, Payload: %u bytes, FIN: %d\n",
            frame_type_str, (unsigned int)arg->payload_length, arg->fin );
    }
    else
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG,
            "[CLIENT] Frame started - Type: %s, Payload: %u bytes, FIN: %d\n",
            frame_type_str, (unsigned int)arg->payload_length, arg->fin );
    }

    /* Validate frame size limits for security */
    if( arg->payload_length > MTB_WEBSOCKET_MAX_FRAME_SIZE )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING,
            "Warning: Frame payload size %u exceeds maximum %d\n",
            (unsigned int)arg->payload_length, MTB_WEBSOCKET_MAX_FRAME_SIZE );
    }

    /* Handle control frame validation */
    if( arg->opcode >= WSLAY_CONNECTION_CLOSE )
    {
        /* Control frames must not be fragmented and payload <= 125 bytes */
        if( !arg->fin || arg->payload_length > MTB_WEBSOCKET_PING_PAYLOAD_MAX_SIZE )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR,
                "Invalid control frame: FIN=%d, payload=%u\n", arg->fin, (unsigned int)arg->payload_length );
        }
    }
}

/*
 * Callback function invoked by wslay_event_recv() when a chunk of
 * frame payload is received.
 */
void websocket_frame_receive_chunk_callback( wslay_event_context_ptr ctx,
    const struct wslay_event_on_frame_recv_chunk_arg *arg, void *user_data )
{
    mtb_websocket_object_t *websocket_obj = (mtb_websocket_object_t *)user_data;

    (void)ctx;

    if( !is_websocket_obj_valid( (mtb_websocket_t)websocket_obj ) || arg == NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid parameters in websocket_frame_receive_chunk_callback\n" );
        return;
    }

#if MTB_WEBSOCKET_ENABLE_STATISTICS
    /* Update frame tracking with chunk data */
    if( websocket_frame_stats.frame_in_progress )
    {
        websocket_frame_stats.current_frame_bytes += arg->data_length;
        websocket_frame_stats.current_frame_chunks++;
        websocket_frame_stats.total_bytes_received += arg->data_length;
        websocket_frame_stats.total_chunks_received++;
    }
#endif

    /* Log chunk reception for debugging (verbose logging) */
    if( websocket_obj->role == MTB_WEBSOCKET_SERVER )
    {
#if MTB_WEBSOCKET_ENABLE_STATISTICS
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG,
            "[SERVER] Frame chunk received - Size: %u bytes, Frame total: %u bytes, Chunk #%u\n",
            (unsigned int)arg->data_length, (unsigned int)websocket_frame_stats.current_frame_bytes, (unsigned int)websocket_frame_stats.current_frame_chunks );
#else
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG,
            "[SERVER] Frame chunk received - Size: %u bytes\n", (unsigned int)arg->data_length );
#endif
    }
    else
    {
#if MTB_WEBSOCKET_ENABLE_STATISTICS
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG,
            "[CLIENT] Frame chunk received - Size: %u bytes, Frame total: %u bytes, Chunk #%u\n",
            (unsigned int)arg->data_length, (unsigned int)websocket_frame_stats.current_frame_bytes, (unsigned int)websocket_frame_stats.current_frame_chunks );
#else
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG,
            "[CLIENT] Frame chunk received - Size: %u bytes\n", (unsigned int)arg->data_length );
#endif
    }

    /* Optional: Perform chunk-level validation or processing */
    if( arg->data_length > MTB_WEBSOCKET_MAX_CHUNK_SIZE )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING,
            "Warning: Chunk size %u exceeds maximum %d\n", (unsigned int)arg->data_length, MTB_WEBSOCKET_MAX_CHUNK_SIZE );
    }
}

/*
 * Callback function invoked by wslay_event_recv() when a frame is
 * completely received.
 */
void websocket_frame_receive_end_callback( wslay_event_context_ptr ctx, void *user_data )
{
    mtb_websocket_object_t *websocket_obj = (mtb_websocket_object_t *)user_data;

    (void)ctx;

    if( !is_websocket_obj_valid( (mtb_websocket_t)websocket_obj ) )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid websocket object in websocket_frame_receive_end_callback\n" );
        return;
    }

#if MTB_WEBSOCKET_ENABLE_STATISTICS
    /* Finalize frame tracking */
    if( websocket_frame_stats.frame_in_progress )
    {
        websocket_frame_stats.frame_in_progress = false;

        /* Log comprehensive frame completion statistics */
        if( websocket_obj->role == MTB_WEBSOCKET_SERVER )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG,
                "[SERVER] Frame completed - Total bytes: %u, Chunks: %u\n",
                (unsigned int)websocket_frame_stats.current_frame_bytes, (unsigned int)websocket_frame_stats.current_frame_chunks );
        }
        else
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG,
                "[CLIENT] Frame completed - Total bytes: %u, Chunks: %u\n",
                (unsigned int)websocket_frame_stats.current_frame_bytes, (unsigned int)websocket_frame_stats.current_frame_chunks );
        }

        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG,
            "[STATS] Overall - Total frames: %u, Total bytes: %u, Total chunks: %u\n",
            (unsigned int)websocket_frame_stats.total_frames_received, (unsigned int)websocket_frame_stats.total_bytes_received,
            (unsigned int)websocket_frame_stats.total_chunks_received );
    }
#else
    /* Basic logging without statistics */
    if( websocket_obj->role == MTB_WEBSOCKET_SERVER )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "[SERVER] Frame reception completed\n" );
    }
    else
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "[CLIENT] Frame reception completed\n" );
    }
#endif
}

/*
 * Callback function invoked by wslay_event_recv() when a message is
 * completely received.
 */
void websocket_message_receive_callback( wslay_event_context_ptr ctx,
                                         const struct wslay_event_on_msg_recv_arg *arg,
                                         void *user_data)
{
    mtb_websocket_object_t *websocket_obj = (mtb_websocket_object_t *)user_data;
    mtb_websocket_event_t event;
    memset( &event, 0x00, sizeof( mtb_websocket_event_t ) );

    if( arg->opcode == WSLAY_TEXT_FRAME || arg->opcode == WSLAY_BINARY_FRAME )
    {
        /* Check if this is a server-side client (client object managed by server) */
        bool is_server_side_client = false;
        if( websocket_obj->role == MTB_WEBSOCKET_CLIENT && websocket_server_instance != NULL )
        {
            /* Verify if this client is actually managed by the server */
            mtb_websocket_client_info_t *client_info = websocket_server_find_client( (mtb_websocket_t)websocket_server_instance, (mtb_websocket_t)websocket_obj );
            is_server_side_client = (client_info != NULL);
        }

        if( is_server_side_client )
        {
            /* This is a server-side client - notify the server application */
            mtb_websocket_msg_type_t msg_type = (arg->opcode == WSLAY_TEXT_FRAME) ? MTB_WEBSOCKET_MSG_TEXT : MTB_WEBSOCKET_MSG_BINARY;

            /* IMPORTANT: Copy message data to prevent buffer reuse corruption */
            uint8_t *msg_copy = malloc( arg->msg_length + 1 );
            if( msg_copy != NULL )
            {
                memcpy( msg_copy, arg->msg, arg->msg_length );
                msg_copy[arg->msg_length] = '\0'; /* Null terminate for safety */

                cy_rslt_t result = websocket_notify_client_message( (mtb_websocket_t)websocket_server_instance,
                                                                    (mtb_websocket_t)websocket_obj,
                                                                    msg_copy,
                                                                    arg->msg_length,
                                                                    msg_type );

                /* Note: msg_copy will be freed by the event processing system */
                if( result != CY_RSLT_SUCCESS )
                {
                    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to notify server of client message: [0x%X]\n", (unsigned int)result );
                    free( msg_copy ); /* Free if notification failed */
                }
            }
            else
            {
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to allocate memory for message copy\n" );
            }

            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Server-side client message received and queued for server application\n" );
        }
        else
        {
            /* This is a regular client application - notify the client application directly */
            event.type = MTB_WEBSOCKET_EVENT_MESSAGE;
            event.message.data = (uint8_t *)arg->msg;
            event.message.length = arg->msg_length;
            event.message.msg_type = (arg->opcode == WSLAY_TEXT_FRAME) ? MTB_WEBSOCKET_MSG_TEXT : MTB_WEBSOCKET_MSG_BINARY;
            call_registered_event_callbacks( (mtb_websocket_t)websocket_obj, &event );
        }
    }
    else if( arg->opcode == WSLAY_PING )
    {
        /* Process ping frame */
        event.type = MTB_WEBSOCKET_EVENT_PING;
        event.ping_pong.data = (uint8_t *)arg->msg;
        event.ping_pong.length = arg->msg_length;
        call_registered_event_callbacks( (mtb_websocket_t)websocket_obj, &event );
    }
    else if( arg->opcode == WSLAY_PONG )
    {
        /* Process pong frame */
        event.type = MTB_WEBSOCKET_EVENT_PONG;
        event.ping_pong.data = (uint8_t *)arg->msg;
        event.ping_pong.length = arg->msg_length;
        call_registered_event_callbacks( (mtb_websocket_t)websocket_obj, &event );
    }
    else if( arg->opcode == WSLAY_CONNECTION_CLOSE )
    {
        /* Process close frame */
        mtb_websocket_status_code_t close_code;
        const char *close_reason = NULL;
        size_t close_reason_length = 0;

        if( arg->msg_length >= 2 )
        {
            close_code = (mtb_websocket_status_code_t)(((uint16_t)arg->msg[0] << 8) | arg->msg[1]);
            if( arg->msg_length > 2 )
            {
                close_reason = (char *)&arg->msg[2];
                close_reason_length = arg->msg_length - 2;
            }
        }
        else
        {
            close_code = MTB_WEBSOCKET_NORMAL_CLOSURE;
        }

        /* Check if this is a server-side client */
        bool is_server_side_client = false;
        mtb_websocket_client_info_t *client_info = NULL;
        if( websocket_obj->role == MTB_WEBSOCKET_CLIENT && websocket_server_instance != NULL )
        {
            /* Verify if this client is actually managed by the server */
            client_info = websocket_server_find_client(
                (mtb_websocket_t)websocket_server_instance,
                (mtb_websocket_t)websocket_obj
            );
            is_server_side_client = (client_info != NULL);
        }

        if( is_server_side_client )
        {
            /* Server-side client graceful disconnect - notify server application */
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO,
                "Server-side client initiated graceful disconnect (code=%d)\n", close_code );

            if( client_info == NULL )
            {
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "client_info unexpectedly NULL\n" );
                return;
            }

            /* Save client handle and client_id before removing from server management,
             * because websocket_server_remove_client() memsets the client_info
             * slot to zero, invalidating the client_info pointer's contents.
             */
            mtb_websocket_t saved_client_handle = client_info->client_handle;
            uint8_t saved_client_id = client_info->client_id;

            /* Remove client from server management */
            cy_rslt_t remove_result = websocket_server_remove_client(
                (mtb_websocket_t)websocket_server_instance,
                (mtb_websocket_t)websocket_obj
            );
            if( remove_result != CY_RSLT_SUCCESS )
            {
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING,
                    "Failed to remove client from server management: [0x%X]\n", (unsigned int)remove_result );
            }

            /* Notify server application with CLIENT_DISCONNECTED event. */
            event.type = MTB_WEBSOCKET_EVENT_CLIENT_DISCONNECTED;

            /* Copy close reason to avoid pointer lifetime issues (arg->msg is volatile).
             * Allocated memory will be freed by call_registered_event_callbacks after
             * callback completes, following the same pattern as MESSAGE events.
             */
            char *close_reason_msg = NULL;
            size_t reason_msg_length = 0;
            if( close_reason != NULL && close_reason_length > 0 )
            {
                close_reason_msg = (char *)malloc( close_reason_length + 1 );
                if( close_reason_msg != NULL )
                {
                    memcpy( close_reason_msg, close_reason, close_reason_length );
                    close_reason_msg[close_reason_length] = '\0'; /* Null terminate */
                    reason_msg_length = close_reason_length;
                }
                else
                {
                    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING,
                        "Failed to allocate memory for close reason copy\n" );
                    /* On malloc failure, set both reason and length to 0 for consistency */
                    reason_msg_length = 0;
                }
            }

            /* Include close information in event */
            event.close.client_handle = saved_client_handle;
            event.close.client_id = saved_client_id;
            event.close.code = close_code;
            event.close.reason = close_reason_msg; /* Use copied string, will be freed by callback system */
            event.close.reason_length = reason_msg_length;
            call_registered_event_callbacks( (mtb_websocket_t)websocket_server_instance, &event );
        }
        else
        {
            /* Regular client application - notify with CLOSE event */

            /* Copy close reason to avoid pointer lifetime issues (arg->msg is volatile).
             * Allocated memory will be freed by call_registered_event_callbacks after
             * callback completes, ensuring pointer remains valid during callback.
             */
            char *close_reason_msg = NULL;
            size_t reason_msg_length = 0;
            if( close_reason != NULL && close_reason_length > 0 )
            {
                close_reason_msg = (char *)malloc( close_reason_length + 1 );
                if( close_reason_msg != NULL )
                {
                    memcpy( close_reason_msg, close_reason, close_reason_length );
                    close_reason_msg[close_reason_length] = '\0'; /* Null terminate */
                    reason_msg_length = close_reason_length;
                }
                else
                {
                    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING,
                        "Failed to allocate memory for close reason copy\n" );
                    /* On malloc failure, set both reason and length to 0 for consistency */
                    reason_msg_length = 0;
                }
            }

            event.type = MTB_WEBSOCKET_EVENT_CLOSE;
            event.close.code = close_code;
            event.close.reason = close_reason_msg; /* Use copied string, will be freed by callback system */
            event.close.reason_length = reason_msg_length;
            call_registered_event_callbacks( (mtb_websocket_t)websocket_obj, &event );
        }
    }
    (void)ctx;
}

struct wslay_event_callbacks ws_client_callbacks = {
      websocket_receive_callback,
      websocket_send_callback,
      websocket_genmask_callback,
      websocket_frame_receive_start_callback, /* on_frame_recv_start_callback */
      websocket_frame_receive_chunk_callback, /* on_frame_recv_callback */
      websocket_frame_receive_end_callback, /* on_frame_recv_end_callback */
      websocket_message_receive_callback
    };

/******************************************************
 *              Library Management
 ******************************************************/

cy_rslt_t mtb_websocket_init( void )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;

    if( websocket_lib_init_status == true )
    {
        uint8_t total_instances = websocket_client_handle_count + (websocket_server_created ? 1 : 0);
        (void)total_instances;
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "WebSocket library is already initialized. Number of WebSocket instances : [%d] \n", total_instances );
        return result;
    }

    result = cy_rtos_init_mutex2( &websocket_db_mutex, true );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Creating new mutex failed\n" );
        return result;
    }
    websocket_db_mutex_init_status = true;

    result = mtb_websocket_network_init();
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "mtb_websocket_network_init failed with Error : [0x%X] \n", (unsigned int)result );
        (void)cy_rtos_deinit_mutex( &websocket_db_mutex );
        websocket_db_mutex_init_status = false;
        return result;
    }

    result = cy_rtos_init_queue( &websocket_event_queue, MTB_WEBSOCKET_EVENT_QUEUE_SIZE, sizeof( mtb_websocket_callback_event_t ) );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_rtos_init_queue failed with Error : [0x%X] \n", (unsigned int)result );
        (void)cy_rtos_deinit_mutex( &websocket_db_mutex );
        (void)mtb_websocket_network_deinit();
        websocket_db_mutex_init_status = false;
        return result;
    }

    result = cy_rtos_create_thread( &websocket_event_process_thread, websocket_event_processing_thread, "WebSocketEventProcessingThread", NULL,
                                    MTB_WEBSOCKET_EVENT_THREAD_STACK_SIZE, MTB_WEBSOCKET_EVENT_THREAD_PRIORITY, 0 );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_rtos_create_thread failed with Error : [0x%X] \n", (unsigned int)result );
        (void)cy_rtos_deinit_mutex( &websocket_db_mutex );
        (void)mtb_websocket_network_deinit();
        (void)cy_rtos_deinit_queue( &websocket_event_queue );
        websocket_db_mutex_init_status = false;
        return result;
    }

    websocket_lib_init_status = true;
    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "WebSocket library initialization successful.\n" );
    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "WebSocket library initialized successfully with mutex, network, and event processing thread\n" );

    return result;
}

cy_rslt_t mtb_websocket_deinit( void )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_callback_event_t event;

    if( websocket_lib_init_status == false )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "WebSocket library not initialized\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_NOT_INITIALIZED;
    }

    if( (websocket_client_handle_count > 0 ) || websocket_server_created )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Active WebSocket handles exist. Cannot deinitialize library\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_ERROR;
    }

    event.socket_event = MTB_WEBSOCKET_SOCKET_EVENT_EXIT_THREAD;
    event.websocket_handle = NULL;

    result = cy_rtos_put_queue( &websocket_event_queue, (void *)&event, MTB_WEBSOCKET_EVENT_QUEUE_TIMEOUT_IN_MSEC, false );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to signal event thread exit: [0x%X] \n", (unsigned int)result );
    }

    result = cy_rtos_join_thread( &websocket_event_process_thread );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to join event processing thread: [0x%X] \n", (unsigned int)result );
    }

    result = cy_rtos_deinit_queue( &websocket_event_queue );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to deinitialize event queue: [0x%X] \n", (unsigned int)result );
    }

    result = mtb_websocket_network_deinit();
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "mtb_websocket_network_deinit failed with Error : [0x%X] \n", (unsigned int)result );
    }

    if( websocket_db_mutex_init_status == true )
    {
        result = cy_rtos_deinit_mutex( &websocket_db_mutex );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to deinitialize database mutex: [0x%X] \n", (unsigned int)result );
        }
        websocket_db_mutex_init_status = false;
        websocket_lib_init_status = false;
    }

    return CY_RSLT_SUCCESS;
}

/******************************************************
 *              Event Processing
 ******************************************************/

void websocket_event_processing_thread( cy_thread_arg_t arg )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_callback_event_t websocket_event;

    (void)arg;

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "Starting websocket_event_processing_thread...\n" );

    while( true )
    {
        result = cy_rtos_get_queue( &websocket_event_queue, (void *)&websocket_event, CY_RTOS_NEVER_TIMEOUT, false );
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_rtos_get_queue failed with Error : [0x%X] \n", (unsigned int)result );
            continue;
        }

        if( websocket_event.socket_event == MTB_WEBSOCKET_SOCKET_EVENT_EXIT_THREAD )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "Exiting websocket_event_processing_thread...\n" );
            break;
        }

        if( websocket_event.websocket_handle == NULL )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "websocket_event.websocket_handle is NULL..!\n" );
            continue;
        }

        if( !is_websocket_obj_valid( websocket_event.websocket_handle ) )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "websocket_event.websocket_handle is not valid..!\n" );
            continue;
        }

        /* Skip events for objects being deleted (e.g. during server shutdown) */
        {
            mtb_websocket_object_t *event_obj = (mtb_websocket_object_t *)websocket_event.websocket_handle;
            if( event_obj->is_being_deleted )
            {
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Skipping event for object being deleted\n" );
                continue;
            }
        }

        switch( websocket_event.socket_event )
        {
            case MTB_WEBSOCKET_SOCKET_EVENT_DATA_RECEIVE:
            {
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Processing data receive event\n" );

                /* Convert handle to object pointer for internal access */
                mtb_websocket_object_t *websocket_obj = (mtb_websocket_object_t *)websocket_event.websocket_handle;

                /* Check if client is in handshake state (server-side client) */
                if( websocket_obj->role == MTB_WEBSOCKET_CLIENT && websocket_obj->state == MTB_WEBSOCKET_STATE_HANDSHAKE )
                {
                    /* This is a server-side client in handshake state - process handshake */
                    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Processing handshake data for server-side client\n" );
                    cy_rslt_t handshake_result = mtb_websocket_server_process_client_data( websocket_event.websocket_handle );
                    if( handshake_result != CY_RSLT_SUCCESS )
                    {
                        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Handshake processing failed: [0x%X]\n", (unsigned int)handshake_result );
                    }
                }
                else if( websocket_obj->client_event_context != NULL )
                {
                    /* Try to acquire process_mutex (non-blocking) to prevent race with mtb_websocket_send() */
                    if( cy_rtos_get_mutex( &websocket_obj->process_mutex, 0 ) == CY_RSLT_SUCCESS )
                    {
                        /* Mutex acquired - process WebSocket frames */
                        int wslay_result = wslay_event_recv( websocket_obj->client_event_context );
                        if( wslay_result != 0 )
                        {
                            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "wslay_event_recv failed with Error : [%d] \n", wslay_result );
                        }
                        /* Flush any queued control frames (e.g. PONG in response to PING) */
                        if( wslay_event_want_write( websocket_obj->client_event_context ) )
                        {
                            int send_result = wslay_event_send( websocket_obj->client_event_context );
                            if( send_result != 0 )
                            {
                                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "wslay_event_send failed with Error : [%d] \n", send_result );
                            }
                        }
                        (void)cy_rtos_set_mutex( &websocket_obj->process_mutex );
                        websocket_event.retry_count = 0; /* Reset on success */
                    }
                    else if( websocket_event.retry_count < MTB_WEBSOCKET_MUTEX_MAX_RETRIES )
                    {
                        /* Exponential backoff: 2ms, 4ms, 8ms, 16ms, 32ms */
                        uint32_t backoff_ms = MTB_WEBSOCKET_BACKOFF_BASE_MS << websocket_event.retry_count;
                        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "process_mutex busy, retry %u/%u (backoff %ums)\n",( websocket_event.retry_count + 1 ), MTB_WEBSOCKET_MUTEX_MAX_RETRIES, (unsigned int)backoff_ms );
                        cy_rtos_delay_milliseconds( backoff_ms );
                        websocket_event.retry_count++;
                        (void)cy_rtos_put_queue( &websocket_event_queue, (void*)&websocket_event, MTB_WEBSOCKET_EVENT_QUEUE_TIMEOUT_IN_MSEC, false );
                    }
                    else
                    {
                        /* Max retries exceeded - drop to prevent infinite flooding */
                        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "process_mutex contention: max retries exceeded, dropping receive event\n" );
                    }
                }
                else
                {
                    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "Received data event for client in unexpected state: role=%d, state=%d\n",
                                         websocket_obj->role, websocket_obj->state);
                }
                break;
            }
            case MTB_WEBSOCKET_SOCKET_EVENT_DISCONNECT:
            {
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "Processing disconnect event\n" );
                mtb_websocket_event_t event;
                memset( &event, 0x00, sizeof( mtb_websocket_event_t ) );

                /* For server-side client disconnections, remove the client from server management */
                mtb_websocket_object_t *disconnected_obj = (mtb_websocket_object_t *)websocket_event.websocket_handle;
                if( disconnected_obj != NULL && disconnected_obj->role == MTB_WEBSOCKET_CLIENT && websocket_server_instance != NULL )
                {
                    /* Look up client_id before removal (removal memsets the slot) */
                    mtb_websocket_client_info_t *disc_client_info = websocket_server_find_client(
                        (mtb_websocket_t)websocket_server_instance, websocket_event.websocket_handle );
                    mtb_websocket_t saved_handle = websocket_event.websocket_handle;
                    uint8_t saved_id = ( disc_client_info != NULL ) ? disc_client_info->client_id : 0;

                    /* This is a server-side client that disconnected - remove it from server management */
                    cy_rslt_t remove_result = websocket_server_remove_client( (mtb_websocket_t)websocket_server_instance, websocket_event.websocket_handle );
                    if( remove_result != CY_RSLT_SUCCESS )
                    {
                        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to remove client from server management: [0x%X]\n", (unsigned int)remove_result );
                    }

                    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "Server-side client removed from management on disconnect\n" );

                    /* Allocate heap memory for disconnect reason to match expected free in callback */
                    const char *disconnect_msg = "Network disconnection";
                    size_t msg_len = strlen( disconnect_msg );
                    char *reason_copy = (char *)malloc( msg_len + 1 );
                    if( reason_copy != NULL )
                    {
                        memcpy( reason_copy, disconnect_msg, msg_len + 1 );
                    }
                    else
                    {
                        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR,
                            "Failed to allocate memory for disconnect reason - event will have NULL reason\n" );
                    }

                    event.type = MTB_WEBSOCKET_EVENT_CLIENT_DISCONNECTED;
                    event.close.client_handle = saved_handle;
                    event.close.client_id = saved_id;
                    event.close.code = MTB_WEBSOCKET_ABNORMAL_CLOSURE; /* Network disconnection */
                    event.close.reason = reason_copy; /* Heap-allocated, will be freed by callback system */
                    event.close.reason_length = ( reason_copy != NULL ) ? msg_len : 0;
                    call_registered_event_callbacks( (mtb_websocket_t)websocket_server_instance, &event );
                }
                else
                {
                    /* Allocate heap memory for disconnect reason to match expected free in callback */
                    const char *disconnect_msg = "Network disconnection";
                    size_t msg_len = strlen( disconnect_msg );
                    char *reason_copy = (char *)malloc( msg_len + 1 );
                    if( reason_copy != NULL )
                    {
                        memcpy( reason_copy, disconnect_msg, msg_len + 1 );
                    }
                    else
                    {
                        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR,
                            "Failed to allocate memory for disconnect reason - event will have NULL reason\n" );
                    }

                    event.type = MTB_WEBSOCKET_EVENT_CLOSE;
                    event.close.code = MTB_WEBSOCKET_ABNORMAL_CLOSURE; /* Network disconnection */
                    event.close.reason = reason_copy; /* Heap-allocated, will be freed by callback system */
                    event.close.reason_length = ( reason_copy != NULL ) ? msg_len : 0;
                    call_registered_event_callbacks( websocket_event.websocket_handle, &event );
                }
                break;
            }
            case MTB_WEBSOCKET_SOCKET_EVENT_STATE_CHANGE:
            {
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Processing state change event\n" );

                mtb_websocket_event_t event;
                event.type = MTB_WEBSOCKET_EVENT_STATE_CHANGE;
                event.state_change.old_state = websocket_event.state_info.old_state;
                event.state_change.new_state = websocket_event.state_info.new_state;
                call_registered_event_callbacks( websocket_event.websocket_handle, &event );
                break;
            }
            case MTB_WEBSOCKET_SOCKET_EVENT_ERROR:
            {
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Processing error event: %s\n",
                                     websocket_event.error_info.description ? websocket_event.error_info.description : "Unknown error" );

                mtb_websocket_event_t event;
                event.type = MTB_WEBSOCKET_EVENT_ERROR;
                event.error.error_code = websocket_event.error_info.error_code;
                event.error.description = websocket_event.error_info.description;
                call_registered_event_callbacks( websocket_event.websocket_handle, &event );
                break;
            }
            case MTB_WEBSOCKET_SOCKET_EVENT_CLIENT_ACCEPTED:
            {
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "Processing client accepted event\n" );

                /* Client is already added to server management after handshake completion */
                /* Just notify the application about the successful connection */

                mtb_websocket_event_t event;
                event.type = MTB_WEBSOCKET_EVENT_CLIENT_ACCEPTED;
                event.client_connection.client_handle = websocket_event.client_info.client_handle;
                event.client_connection.client_id = websocket_event.client_info.client_id;
                call_registered_event_callbacks( websocket_event.websocket_handle, &event );
                break;
            }
            case MTB_WEBSOCKET_SOCKET_EVENT_CLIENT_MESSAGE:
            {
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Processing client message event\n" );

                mtb_websocket_event_t event;
                event.type = MTB_WEBSOCKET_EVENT_MESSAGE;
                event.message.client_handle = websocket_event.client_message_info.client_handle;
                event.message.client_id = websocket_event.client_message_info.client_id;
                event.message.data = websocket_event.client_message_info.message_data;
                event.message.length = websocket_event.client_message_info.message_length;
                event.message.msg_type = websocket_event.client_message_info.message_type;
                call_registered_event_callbacks( websocket_event.websocket_handle, &event );
                break;
            }
            case MTB_WEBSOCKET_SOCKET_EVENT_BROADCAST_COMPLETE:
            {
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "Processing broadcast complete event\n" );

                mtb_websocket_event_t event;
                event.type = MTB_WEBSOCKET_EVENT_BROADCAST_COMPLETE;
                event.client_connection.client_id = websocket_event.broadcast_info.clients_count;
                /* Store broadcast result in unused field or handle differently */
                call_registered_event_callbacks( websocket_event.websocket_handle, &event );
                break;
            }
            default:
                mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Unknown socket event: %d\n", websocket_event.socket_event );
                break;
        }
    }

    result = cy_rtos_exit_thread();
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "cy_rtos_exit_thread failed with Error : [0x%X] \n", (unsigned int)result );
    }
}

/******************************************************
 *           Thread-Safe Object Management
 ******************************************************/

bool is_websocket_obj_valid(mtb_websocket_t handle)
{
    mtb_websocket_object_t *websocket_obj = (mtb_websocket_object_t *)handle;

    if( (websocket_obj == NULL) || (websocket_obj->websocket_magic_header != MTB_WEBSOCKET_MAGIC_HEADER) ||
        (websocket_obj->websocket_magic_footer != MTB_WEBSOCKET_MAGIC_FOOTER) )
    {
        return false;
    }
    return true;
}

/* Thread-safe object access with reference counting - keeps process_mutex held */
mtb_websocket_object_t* websocket_get_object_safe(mtb_websocket_t handle)
{
    mtb_websocket_object_t *websocket_obj = (mtb_websocket_object_t *)handle;

    if( !is_websocket_obj_valid(handle) )
    {
        return NULL;
    }

    /* Get database mutex first, then object mutex (consistent ordering) */
    if( cy_rtos_get_mutex( &websocket_db_mutex, CY_RTOS_NEVER_TIMEOUT ) != CY_RSLT_SUCCESS )
    {
        return NULL;
    }

    if( cy_rtos_get_mutex( &websocket_obj->process_mutex, CY_RTOS_NEVER_TIMEOUT ) != CY_RSLT_SUCCESS )
    {
        (void)cy_rtos_set_mutex(&websocket_db_mutex);
        return NULL;
    }

    /* Check if object is being deleted */
    if( websocket_obj->is_being_deleted )
    {
        (void)cy_rtos_set_mutex( &websocket_obj->process_mutex );
        (void)cy_rtos_set_mutex( &websocket_db_mutex );
        return NULL;
    }

    /* Increment reference count */
    websocket_obj->ref_count++;

    /* Release database mutex but KEEP process_mutex for caller */
    (void)cy_rtos_set_mutex(&websocket_db_mutex);

    return websocket_obj;
}

/* Release object reference and process_mutex */
void websocket_release_object_safe( mtb_websocket_t handle )
{
    mtb_websocket_object_t *websocket_obj = (mtb_websocket_object_t *)handle;

    if( !is_websocket_obj_valid(handle) )
    {
        return;
    }

    /* Caller should already hold process_mutex */
    if( websocket_obj->ref_count > 0 )
    {
        websocket_obj->ref_count--;
    }
    (void)cy_rtos_set_mutex(&websocket_obj->process_mutex);
}

/* Thread-safe state change */
cy_rslt_t websocket_change_state_safe( mtb_websocket_t handle, mtb_websocket_state_t new_state )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_object_t *websocket_obj = (mtb_websocket_object_t *)handle;

    if( !is_websocket_obj_valid(handle) )
    {
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    result = cy_rtos_get_mutex(&websocket_obj->process_mutex, CY_RTOS_NEVER_TIMEOUT);
    if( result != CY_RSLT_SUCCESS )
    {
        return result;
    }

    if( !websocket_obj->is_being_deleted )
    {
        websocket_obj->state = new_state;
    }

    (void)cy_rtos_set_mutex(&websocket_obj->process_mutex);
    return result;
}

/******************************************************
 *              Network Callbacks
 ******************************************************/

cy_rslt_t websocket_network_disconnect_callback( cy_socket_t socket_handle, void *arg )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_callback_event_t event;
    mtb_websocket_object_t *websocket_obj = NULL;

    if( arg == NULL )
    {
        return CY_RSLT_SUCCESS;
    }

    websocket_obj = websocket_get_object_safe((mtb_websocket_t)arg);
    if( websocket_obj == NULL )
    {
        return CY_RSLT_SUCCESS;
    }
    /* Note: process_mutex is held by websocket_get_object_safe() */

    /* Thread-safe state update */
    if( websocket_obj->state == MTB_WEBSOCKET_STATE_OPEN )
    {
        websocket_obj->state = MTB_WEBSOCKET_STATE_CLOSED;
    }

    /* Initialize event struct completely to prevent shallow copy issues */
    memset( &event, 0x00, sizeof( mtb_websocket_callback_event_t ) );
    event.socket_event = MTB_WEBSOCKET_SOCKET_EVENT_DISCONNECT;
    event.websocket_handle = (mtb_websocket_t)arg;
    event.retry_count = 0;

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "Network disconnection notification from socket layer.\n" );

    result = cy_rtos_put_queue( &websocket_event_queue, (void *)&event, MTB_WEBSOCKET_EVENT_QUEUE_TIMEOUT_IN_MSEC, false );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to queue disconnect event: [0x%X] \n", (unsigned int)result );
    }

    websocket_release_object_safe((mtb_websocket_t)arg);
    return result;
}

void websocket_network_disconnect_callback_client( void *user_data )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_callback_event_t event;
    mtb_websocket_object_t *websocket_obj = NULL;

    if( user_data == NULL )
    {
        return;
    }

    websocket_obj = websocket_get_object_safe((mtb_websocket_t)user_data);
    if( websocket_obj == NULL )
    {
        return;
    }
    /* Note: process_mutex is held by websocket_get_object_safe() */

    /* Thread-safe state update */
    if( websocket_obj->state == MTB_WEBSOCKET_STATE_OPEN )
    {
        websocket_obj->state = MTB_WEBSOCKET_STATE_CLOSED;
    }

    /* Initialize event struct completely to prevent shallow copy issues */
    memset( &event, 0x00, sizeof( mtb_websocket_callback_event_t ) );
    event.socket_event = MTB_WEBSOCKET_SOCKET_EVENT_DISCONNECT;
    event.websocket_handle = (mtb_websocket_t)user_data;
    event.retry_count = 0;

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "Network disconnection notification from client socket layer.\n" );

    result = cy_rtos_put_queue( &websocket_event_queue, (void *)&event, MTB_WEBSOCKET_EVENT_QUEUE_TIMEOUT_IN_MSEC, false );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to queue disconnect event: [0x%X] \n", (unsigned int)result );
    }

    websocket_release_object_safe((mtb_websocket_t)user_data);
}

cy_rslt_t websocket_network_receive_callback( cy_socket_t socket_handle, void *arg )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_callback_event_t event;

    if( arg == NULL )
    {
        return CY_RSLT_SUCCESS;
    }

    /* Quick validation without mutex - just check magic numbers */
    if( !is_websocket_obj_valid((mtb_websocket_t)arg) )
    {
        return CY_RSLT_SUCCESS;
    }

    /* Initialize event struct completely to prevent shallow copy issues and undefined fields */
    memset( &event, 0x00, sizeof( mtb_websocket_callback_event_t ) );
    event.socket_event = MTB_WEBSOCKET_SOCKET_EVENT_DATA_RECEIVE;
    event.websocket_handle = (mtb_websocket_t)arg;
    event.retry_count = 0; /* Initialize to 0 for first attempt */

    result = cy_rtos_put_queue( &websocket_event_queue, (void *)&event, MTB_WEBSOCKET_EVENT_QUEUE_TIMEOUT_IN_MSEC, false );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to queue receive event: [0x%X] \n", (unsigned int)result );
    }
    return result;
}

void websocket_network_receive_callback_client( void *user_data )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_callback_event_t event;

    if( user_data == NULL )
    {
        return;
    }

    /* Quick validation without mutex - just check magic numbers */
    if( !is_websocket_obj_valid((mtb_websocket_t)user_data) )
    {
        return;
    }

    /* Initialize event struct completely to prevent shallow copy issues and undefined fields */
    memset( &event, 0x00, sizeof( mtb_websocket_callback_event_t ) );
    event.socket_event = MTB_WEBSOCKET_SOCKET_EVENT_DATA_RECEIVE;
    event.websocket_handle = (mtb_websocket_t)user_data;
    event.retry_count = 0; /* Initialize to 0 for first attempt */

    result = cy_rtos_put_queue( &websocket_event_queue, (void *)&event, MTB_WEBSOCKET_EVENT_QUEUE_TIMEOUT_IN_MSEC, false );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to queue receive event: [0x%X] \n", (unsigned int)result );
    }
}

/******************************************************
 *              Event Callbacks
 ******************************************************/

void call_registered_event_callbacks( mtb_websocket_t handle, const mtb_websocket_event_t *event )
{
    mtb_websocket_object_t *websocket_obj = (mtb_websocket_object_t *)handle;
    cy_rslt_t callback_result;

    if( websocket_obj->user_callback != NULL )
    {
        callback_result = websocket_obj->user_callback( handle, event, websocket_obj->user_data );
        if( callback_result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "User callback returned error: [0x%X] \n", (unsigned int)callback_result );
        }
    }

    /* Free dynamically allocated message data for server side client message events. */
    if( (websocket_obj->role == MTB_WEBSOCKET_SERVER) && (event->type == MTB_WEBSOCKET_EVENT_MESSAGE)  && (event->message.data != NULL) )
    {
        free( (void*)event->message.data );
    }

    /* Free dynamically allocated close reason for CLOSE and CLIENT_DISCONNECTED events. */
    if( (event->type == MTB_WEBSOCKET_EVENT_CLOSE || event->type == MTB_WEBSOCKET_EVENT_CLIENT_DISCONNECTED) && (event->close.reason != NULL) )
    {
        free( (void*)event->close.reason );
    }
}

/******************************************************
 *              Utility Functions
 ******************************************************/

void websocket_base64_encode( const uint8_t *input, size_t input_len, char *output )
{
    const char base64_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t i, j;

    for( i = 0, j = 0; i < input_len; i += 3, j += 4 )
    {
        uint32_t value = (uint32_t)input[i] << 16;
        if( i + 1 < input_len ) value |= (uint32_t)input[i + 1] << 8;
        if( i + 2 < input_len ) value |= input[i + 2];

        output[j] = base64_chars[(value >> 18) & MTB_WEBSOCKET_BASE64_CHAR_MASK];
        output[j + 1] = base64_chars[(value >> 12) & MTB_WEBSOCKET_BASE64_CHAR_MASK];
        output[j + 2] = (i + 1 < input_len) ? base64_chars[(value >> 6) & MTB_WEBSOCKET_BASE64_CHAR_MASK] : '=';
        output[j + 3] = (i + 2 < input_len) ? base64_chars[value & MTB_WEBSOCKET_BASE64_CHAR_MASK] : '=';
    }
    output[j] = '\0';
}

void websocket_generate_key( char *key_base64 )
{
    uint8_t key_bytes[MTB_WEBSOCKET_KEY_LENGTH];
    size_t out_len = 0;
    cy_rslt_t result = mtb_websocket_get_random_bytes( key_bytes, MTB_WEBSOCKET_KEY_LENGTH, &out_len );
    if( !(result == CY_RSLT_SUCCESS && out_len == MTB_WEBSOCKET_KEY_LENGTH) )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR,
            "websocket_generate_key() failed. Setting key to 0x00 \n");
        memset( &key_bytes[0], 0x00, MTB_WEBSOCKET_KEY_LENGTH );
    }
    websocket_base64_encode( key_bytes, MTB_WEBSOCKET_KEY_LENGTH, key_base64 );
}

/* Basic SHA-1 implementation for WebSocket handshake */
void websocket_sha1( const uint8_t *input, size_t input_len, uint8_t *output )
{
    /* Initialize hash values */
    uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
    uint8_t *padded_msg;
    size_t padded_len;
    uint32_t w[80];
    uint32_t a, b, c, d, e, f, k, temp;
    size_t i, j;

    /* Calculate padded message length */
    padded_len = input_len + 1; /* Add 1 for the '1' bit */
    while( (padded_len % 64) != 56 )
    {
        padded_len++;
    }
    padded_len += 8; /* Add 8 bytes for length */

    /* Create padded message */
    padded_msg = (uint8_t *)malloc(padded_len);
    if( padded_msg == NULL )
    {
        /* Handle allocation failure */
        memset( output, 0x00, MTB_WEBSOCKET_SHA1_HASH_SIZE );
        return;
    }

    /* Initialize padded message */
    memset( padded_msg, 0x00, padded_len );

    /* Copy original message */
    memcpy( padded_msg, input, input_len );

    /* Add padding */
    padded_msg[input_len] = 0x80;
    for( i = input_len + 1; i < padded_len - 8; i++ )
    {
        padded_msg[i] = 0x00;
    }

    /* Add length in bits as big-endian 64-bit number */
    uint64_t bit_len = (uint64_t)input_len * 8;
    for( i = 0; i < 8; i++ )
    {
        padded_msg[padded_len - 8 + i] = (uint8_t)(bit_len >> (56 - 8 * i));
    }

    /* Process message in 512-bit chunks */
    for( i = 0; i < padded_len; i += 64 )
    {
        /* Break chunk into sixteen 32-bit big-endian words */
        for( j = 0; j < 16; j++ )
        {
            w[j] = ((uint32_t)padded_msg[i + j * 4] << 24) |
                   ((uint32_t)padded_msg[i + j * 4 + 1] << 16) |
                   ((uint32_t)padded_msg[i + j * 4 + 2] << 8) |
                   padded_msg[i + j * 4 + 3];
        }

        /* Extend the sixteen 32-bit words into eighty 32-bit words */
        for( j = 16; j < 80; j++ )
        {
            temp = w[j - 3] ^ w[j - 8] ^ w[j - 14] ^ w[j - 16];
            w[j] = (temp << 1) | (temp >> 31);
        }

        /* Initialize hash value for this chunk */
        a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4];

        /* Main loop */
        for( j = 0; j < 80; j++ )
        {
            if( j < 20 )
            {
                f = (b & c) | ((~b) & d);
                k = 0x5A827999;
            }
            else if( j < 40 )
            {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1;
            }
            else if( j < 60 )
            {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDC;
            }
            else
            {
                f = b ^ c ^ d;
                k = 0xCA62C1D6;
            }

            temp = ((a << 5) | (a >> 27)) + f + e + k + w[j];
            e = d; d = c; c = (b << 30) | (b >> 2); b = a; a = temp;
        }

        /* Add this chunk's hash to result so far */
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    }

    /* Convert hash to bytes */
    for( i = 0; i < 5; i++ )
    {
        output[i * 4] = (uint8_t)(h[i] >> 24);
        output[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        output[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        output[i * 4 + 3] = (uint8_t)h[i];
    }

    free(padded_msg);
}

void websocket_calculate_accept_key( const char *websocket_key, char *accept_key )
{
    char key_guid_concat[MTB_WEBSOCKET_BASE64_KEY_LENGTH + MTB_WEBSOCKET_GUID_LENGTH + 1]; /* key + GUID + null */
    uint8_t sha1_hash[MTB_WEBSOCKET_SHA1_HASH_SIZE]; /* SHA-1 produces 160-bit (20-byte) hash */

    /* Concatenate WebSocket key with magic GUID */
    snprintf( key_guid_concat, sizeof( key_guid_concat ), "%s%s", websocket_key, MTB_WEBSOCKET_GUID );

    /* Calculate SHA-1 hash */
    websocket_sha1((const uint8_t *)key_guid_concat, strlen(key_guid_concat), sha1_hash);

    /* Base64 encode the hash */
    websocket_base64_encode(sha1_hash, MTB_WEBSOCKET_SHA1_HASH_SIZE, accept_key);
}

cy_rslt_t websocket_validate_response( const char *response, const char *expected_accept )
{
    char *status_line, *accept_header, *accept_end;
    char actual_accept[MTB_WEBSOCKET_ACCEPT_KEY_LENGTH + 1];

    /* Check for HTTP 101 Switching Protocols */
    status_line = strstr(response, "HTTP/1.1 101");
    if( status_line == NULL )
    {
        status_line = strstr(response, "HTTP/1.0 101");
        if( status_line == NULL )
        {
            mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR,
                "Invalid HTTP status in WebSocket response. Expected '101 Switching Protocols'\n");
            return MTB_RSLT_MODULE_WEBSOCKET_HANDSHAKE_FAILED;
        }
    }

    /* Verify it's "101 Switching Protocols" */
    if( !strstr(status_line, "101") || !strstr(response, "Switching Protocols") )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR,
            "HTTP response is not '101 Switching Protocols'. WebSocket handshake failed\n");
        return MTB_RSLT_MODULE_WEBSOCKET_HANDSHAKE_FAILED;
    }

    /* Check for Connection: Upgrade header */
    if( strstr(response, "Connection: Upgrade") == NULL && strstr(response, "connection: upgrade") == NULL )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR,
            "Missing 'Connection: Upgrade' header in WebSocket response\n");
        return MTB_RSLT_MODULE_WEBSOCKET_HANDSHAKE_FAILED;
    }

    /* Check for Upgrade: websocket header */
    if( strstr(response, "Upgrade: websocket") == NULL && strstr(response, "upgrade: websocket") == NULL )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR,
            "Missing 'Upgrade: websocket' header in WebSocket response\n");
        return MTB_RSLT_MODULE_WEBSOCKET_HANDSHAKE_FAILED;
    }

    /* Find Sec-WebSocket-Accept header */
    accept_header = strstr(response, "Sec-WebSocket-Accept:");
    if( accept_header == NULL )
    {
        accept_header = strstr(response, "sec-websocket-accept:");
        if( accept_header == NULL )
        {
            mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR,
                "Missing 'Sec-WebSocket-Accept' header in WebSocket response\n");
            return MTB_RSLT_MODULE_WEBSOCKET_HANDSHAKE_FAILED;
        }
        accept_header += strlen("sec-websocket-accept:");
    }
    else
    {
        accept_header += strlen("Sec-WebSocket-Accept:");
    }

    /* Skip whitespace */
    while( *accept_header == ' ' || *accept_header == '\t' )
    {
        accept_header++;
    }

    /* Find end of accept key (before \r\n) */
    accept_end = strstr(accept_header, "\r\n");
    if( accept_end == NULL )
    {
        accept_end = strstr(accept_header, "\n");
    }

    if( accept_end == NULL || (accept_end - accept_header) > MTB_WEBSOCKET_ACCEPT_KEY_LENGTH )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR,
            "Invalid 'Sec-WebSocket-Accept' header format\n");
        return MTB_RSLT_MODULE_WEBSOCKET_HANDSHAKE_FAILED;
    }

    /* Copy actual accept key */
    memset( actual_accept, 0x00, sizeof( actual_accept ) );
    strncpy(actual_accept, accept_header, accept_end - accept_header);

    /* Compare accept keys */
    if( strcmp(actual_accept, expected_accept) != 0 )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR,
            "WebSocket accept key mismatch. Expected: '%s', Got: '%s'\n",
            expected_accept, actual_accept);
        return MTB_RSLT_MODULE_WEBSOCKET_HANDSHAKE_FAILED;
    }

    return CY_RSLT_SUCCESS;
}

/******************************************************
 *              State Management
 ******************************************************/

bool websocket_is_valid_state_transition(mtb_websocket_state_t from_state, mtb_websocket_state_t to_state, mtb_websocket_role_t role)
{
    /* Valid state transitions for client and server */
    switch (from_state)
    {
        case MTB_WEBSOCKET_STATE_INIT:
            return (to_state == MTB_WEBSOCKET_STATE_CONNECTING || to_state == MTB_WEBSOCKET_STATE_LISTENING ||
                    to_state == MTB_WEBSOCKET_STATE_CLOSED);
        case MTB_WEBSOCKET_STATE_CONNECTING:
            return (to_state == MTB_WEBSOCKET_STATE_HANDSHAKE || to_state == MTB_WEBSOCKET_STATE_CLOSED ||
                    to_state == MTB_WEBSOCKET_STATE_ERROR);
        case MTB_WEBSOCKET_STATE_HANDSHAKE:
            return (to_state == MTB_WEBSOCKET_STATE_OPEN || to_state == MTB_WEBSOCKET_STATE_CLOSED ||
                    to_state == MTB_WEBSOCKET_STATE_ERROR);
        case MTB_WEBSOCKET_STATE_LISTENING:
            return (to_state == MTB_WEBSOCKET_STATE_OPEN || to_state == MTB_WEBSOCKET_STATE_CLOSED ||
                    to_state == MTB_WEBSOCKET_STATE_ERROR);
        case MTB_WEBSOCKET_STATE_OPEN:
            return (to_state == MTB_WEBSOCKET_STATE_CLOSING || to_state == MTB_WEBSOCKET_STATE_CLOSED ||
                    to_state == MTB_WEBSOCKET_STATE_ERROR);
        case MTB_WEBSOCKET_STATE_CLOSING:
            return (to_state == MTB_WEBSOCKET_STATE_CLOSED || to_state == MTB_WEBSOCKET_STATE_ERROR);
        case MTB_WEBSOCKET_STATE_CLOSED:
        case MTB_WEBSOCKET_STATE_ERROR:
            return false; /* Terminal states */
        default:
            return false;
    }
}

bool websocket_can_send_data(mtb_websocket_state_t state)
{
    /* Data can only be sent in OPEN state */
    return (state == MTB_WEBSOCKET_STATE_OPEN);
}

bool websocket_can_receive_data(mtb_websocket_state_t state)
{
    /* Data can only be received in OPEN state */
    return (state == MTB_WEBSOCKET_STATE_OPEN);
}

cy_rslt_t websocket_notify_state_change( mtb_websocket_t handle, mtb_websocket_state_t new_state )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_callback_event_t event;
    mtb_websocket_object_t *websocket_obj = (mtb_websocket_object_t *)handle;
    mtb_websocket_state_t old_state = websocket_obj->state;

    /* Validate state transition */
    if( !websocket_is_valid_state_transition(old_state, new_state, websocket_obj->role) )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING,
            "Invalid state transition from %d to %d for role %d\n", old_state, new_state, websocket_obj->role);
        return MTB_RSLT_MODULE_WEBSOCKET_ERROR;
    }

    if( old_state != new_state )
    {
        websocket_obj->state = new_state;

        event.socket_event = MTB_WEBSOCKET_SOCKET_EVENT_STATE_CHANGE;
        event.websocket_handle = handle;
        event.state_info.old_state = old_state;
        event.state_info.new_state = new_state;

        result = cy_rtos_put_queue(&websocket_event_queue, (void *)&event, MTB_WEBSOCKET_EVENT_QUEUE_TIMEOUT_IN_MSEC, false);
        if( result != CY_RSLT_SUCCESS )
        {
            mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to queue state change event: [0x%X]\n", (unsigned int)result);
        }

        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_INFO, "WebSocket state changed from %d to %d\n", old_state, new_state);
    }

    return result;
}

cy_rslt_t websocket_notify_error( mtb_websocket_t handle, cy_rslt_t error_code, const char *description )
{
    cy_rslt_t result = CY_RSLT_SUCCESS;
    mtb_websocket_callback_event_t event;

    event.socket_event = MTB_WEBSOCKET_SOCKET_EVENT_ERROR;
    event.websocket_handle = handle;
    event.error_info.error_code = error_code;
    event.error_info.description = description;

    result = cy_rtos_put_queue( &websocket_event_queue, (void *)&event, MTB_WEBSOCKET_EVENT_QUEUE_TIMEOUT_IN_MSEC, false );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to queue error event: [0x%X] \n", (unsigned int)result );
    }

    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "WebSocket error: %s (0x%08X)\n", description ? description : "Unknown error", (unsigned int)error_code );

    return result;
}

/******************************************************
 *           Common API Functions Implementation
 ******************************************************/

cy_rslt_t mtb_websocket_register_event_callback( mtb_websocket_t websocket_handle,
                                                 mtb_websocket_callback_t event_callback,
                                                 void *user_data )
{
    mtb_websocket_object_t *websocket_obj = NULL;
    cy_rslt_t result = CY_RSLT_SUCCESS;

    if( (websocket_handle == NULL) || (event_callback == NULL) )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_register_event_callback()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    websocket_obj = websocket_get_object_safe(websocket_handle);
    if( websocket_obj == NULL )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid websocket handle in mtb_websocket_register_event_callback()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_INVALID_HANDLE;
    }

    /* Store the callback and user data */
    websocket_obj->user_callback = event_callback;
    websocket_obj->user_data = user_data;

    websocket_release_object_safe(websocket_handle);

    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Event callback registered successfully\n");
    return result;
}

cy_rslt_t mtb_websocket_deregister_event_callback( mtb_websocket_t websocket_handle,
                                                   mtb_websocket_callback_t event_callback )
{
    mtb_websocket_object_t *websocket_obj = NULL;
    cy_rslt_t result = CY_RSLT_SUCCESS;

    if( (websocket_handle == NULL) || (event_callback == NULL) )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_deregister_event_callback()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    websocket_obj = websocket_get_object_safe(websocket_handle);
    if( websocket_obj == NULL )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid websocket handle in mtb_websocket_deregister_event_callback()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_INVALID_HANDLE;
    }

    /* Clear the callback if it matches */
    if( websocket_obj->user_callback == event_callback )
    {
        websocket_obj->user_callback = NULL;
        websocket_obj->user_data = NULL;
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Event callback deregistered successfully\n");
    }
    else
    {
        result = MTB_RSLT_MODULE_WEBSOCKET_ERROR;
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Event callback not found for deregistration\n");
    }

    websocket_release_object_safe(websocket_handle);
    return result;
}

cy_rslt_t mtb_websocket_send( mtb_websocket_t websocket_handle, mtb_websocket_msg_type_t msg_type, const void *buf, size_t size )
{
    mtb_websocket_object_t *websocket_obj = NULL;
    cy_rslt_t result = CY_RSLT_SUCCESS;
    struct wslay_event_msg msg;
    uint8_t wslay_opcode;
    size_t max_payload_size;
    const char *msg_type_str;

    (void)msg_type_str;

    if( websocket_handle == NULL )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_send(): NULL handle\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    /* Validate message type and determine opcode */
    switch( msg_type )
    {
        case MTB_WEBSOCKET_MSG_TEXT:
            wslay_opcode = WSLAY_TEXT_FRAME;
            max_payload_size = MTB_WEBSOCKET_MAX_FRAME_SIZE;
            msg_type_str = "text";
            break;
        case MTB_WEBSOCKET_MSG_BINARY:
            wslay_opcode = WSLAY_BINARY_FRAME;
            max_payload_size = MTB_WEBSOCKET_MAX_FRAME_SIZE;
            msg_type_str = "binary";
            break;
        case MTB_WEBSOCKET_MSG_PING:
            wslay_opcode = WSLAY_PING;
            max_payload_size = MTB_WEBSOCKET_PING_PAYLOAD_MAX_SIZE;
            msg_type_str = "ping";
            break;
        default:
            mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR,
                "Invalid message type: %d. Only TEXT, BINARY, and PING are supported\n", msg_type);
            return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    /* For TEXT and BINARY, payload is required. For PING, payload is optional */
    if( msg_type != MTB_WEBSOCKET_MSG_PING )
    {
        if( buf == NULL || size == 0 )
        {
            mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR,
                "Bad arguments to mtb_websocket_send(): NULL buffer or zero size for %s message\n", msg_type_str);
            return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
        }
    }

    /* Validate payload size against message-type-specific limit */
    if( size > max_payload_size )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR,
            "%s payload size exceeds maximum allowed: %u > %u\n",
            msg_type_str, (unsigned int)size, (unsigned int)max_payload_size);
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    websocket_obj = websocket_get_object_safe(websocket_handle);
    if( websocket_obj == NULL )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid websocket handle in mtb_websocket_send()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_INVALID_HANDLE;
    }

    if( !websocket_can_send_data(websocket_obj->state) )
    {
        websocket_release_object_safe(websocket_handle);
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR,
            "Cannot send %s message in current state: %d\n", msg_type_str, websocket_obj->state);
        return MTB_RSLT_MODULE_WEBSOCKET_NOT_CONNECTED;
    }

    /* Prepare WebSocket message */
    memset( &msg, 0x00, sizeof( msg ) );
    msg.msg = (const uint8_t *)buf;
    msg.msg_length = size;
    msg.opcode = wslay_opcode;

    /* Queue the message for sending */
    if( wslay_event_queue_msg( websocket_obj->client_event_context, &msg ) != 0 )
    {
        websocket_release_object_safe(websocket_handle);
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to queue %s message for sending\n", msg_type_str);
        return MTB_RSLT_MODULE_WEBSOCKET_SEND_FAIL;
    }

    /* Trigger the send operation */
    if( wslay_event_send( websocket_obj->client_event_context ) != 0 )
    {
        websocket_release_object_safe(websocket_handle);
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to send %s message\n", msg_type_str);
        return MTB_RSLT_MODULE_WEBSOCKET_SEND_FAIL;
    }

    websocket_release_object_safe(websocket_handle);
    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "WebSocket %s message sent successfully\n", msg_type_str);
    return result;
}

cy_rslt_t mtb_websocket_disconnect( mtb_websocket_t websocket_handle )
{
    mtb_websocket_object_t *websocket_obj = NULL;
    cy_rslt_t result = CY_RSLT_SUCCESS;

    if( websocket_handle == NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_disconnect()\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    websocket_obj = websocket_get_object_safe( websocket_handle );
    if( websocket_obj == NULL )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid websocket handle in mtb_websocket_disconnect()\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_INVALID_HANDLE;
    }

    /* Always deregister the receive callback to prevent spurious DATA_RECEIVE events
     * during reconnection. This must happen before the early return for CLOSED state,
     * because the disconnect callback (e.g., keepalive timeout) sets state to CLOSED
     * but does NOT deregister the receive callback. */
    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Deregistering socket receive callback\n" );
    result = mtb_websocket_network_deregister_receive_callback( &(websocket_obj->network_context) );
    if( result != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to deregister network receive callback during disconnect\n" );
    }

    if( websocket_obj->state == MTB_WEBSOCKET_STATE_CLOSED )
    {
        websocket_release_object_safe( websocket_handle );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "WebSocket already disconnected\n" );
        return CY_RSLT_SUCCESS;
    }

    /* Verify that transitioning to CLOSING is allowed for this object's role.
     * Use centralized transition validation to avoid duplicating state logic. */
    if( !websocket_is_valid_state_transition( websocket_obj->state, MTB_WEBSOCKET_STATE_CLOSING, websocket_obj->role ) )
    {
        websocket_release_object_safe( websocket_handle );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR,
            "WebSocket disconnect failed: invalid state transition %d -> %d for role %d\n",
            websocket_obj->state, MTB_WEBSOCKET_STATE_CLOSING, websocket_obj->role );
        return MTB_RSLT_MODULE_WEBSOCKET_ERROR;
    }

    /* Change state to CLOSING */
    result = websocket_change_state_safe( websocket_handle, MTB_WEBSOCKET_STATE_CLOSING );
    if( result != CY_RSLT_SUCCESS )
    {
        websocket_release_object_safe( websocket_handle );
        return result;
    }

    /* Queue close frame */
    struct wslay_event_msg close_msg = {
        WSLAY_CONNECTION_CLOSE, NULL, 0
    };

    if( wslay_event_queue_msg( websocket_obj->client_event_context, &close_msg ) != 0 )
    {
        websocket_release_object_safe( websocket_handle );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to queue close frame\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_ERROR;
    }

    /* Send close frame */
    if( wslay_event_send( websocket_obj->client_event_context ) != 0 )
    {
        websocket_release_object_safe( websocket_handle );
        mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_ERR, "Failed to send close frame\n" );
        return MTB_RSLT_MODULE_WEBSOCKET_ERROR;
    }

    /* Disconnect the network */
    mtb_websocket_network_disconnect( &(websocket_obj->network_context) );
    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Network disconnected during disconnect\n" );

    /* Change state to CLOSED */
    websocket_change_state_safe( websocket_handle, MTB_WEBSOCKET_STATE_CLOSED );

    websocket_release_object_safe( websocket_handle );
    mtb_websocket_log_msg( CYLF_MIDDLEWARE, CY_LOG_INFO, "WebSocket disconnected successfully\n" );
    return result;
}

cy_rslt_t mtb_websocket_delete( mtb_websocket_t websocket_handle )
{
    mtb_websocket_object_t *websocket_obj = NULL;
    cy_rslt_t result = CY_RSLT_SUCCESS;

    if( websocket_handle == NULL )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_delete()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    websocket_obj = websocket_get_object_safe(websocket_handle);
    if( websocket_obj == NULL )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid websocket handle in mtb_websocket_delete()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_INVALID_HANDLE;
    }

    /* Mark as being deleted to prevent new operations */
    websocket_obj->is_being_deleted = true;

    /* Disconnect if still connected */
    if( websocket_obj->state != MTB_WEBSOCKET_STATE_CLOSED )
    {
        mtb_websocket_disconnect( websocket_handle );
    }

    /* Clean up WSLAY context */
    if( websocket_obj->client_event_context )
    {
        wslay_event_context_free( websocket_obj->client_event_context );
        websocket_obj->client_event_context = NULL;
    }

    /* Clean up network resources: TLS context, socket, and root CA certificate */
    if( mtb_websocket_network_delete( &(websocket_obj->network_context) ) != CY_RSLT_SUCCESS )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "Failed to clean up network context during websocket delete\n");
    }
    else
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Network context deleted during websocket delete\n");
    }

    /* Clean up server client management if this is a server */
    if( websocket_obj->role == MTB_WEBSOCKET_SERVER && websocket_obj->server_clients )
    {
        websocket_server_cleanup_client_management(websocket_obj);
    }

    /* Undo the ref_count increment and mutex acquire from websocket_get_object_safe().
     * Must release mutex before deinitializing it to avoid use-after-free. */
    if( websocket_obj->ref_count > 0 )
    {
        websocket_obj->ref_count--;
    }
    (void)cy_rtos_set_mutex(&websocket_obj->process_mutex);

    /* Clean up process mutex */
    cy_rtos_deinit_mutex(&websocket_obj->process_mutex);

    /* Clear magic numbers */
    websocket_obj->websocket_magic_header = 0;
    websocket_obj->websocket_magic_footer = 0;

    /* Remove from database */
    cy_rtos_get_mutex(&websocket_db_mutex, CY_RTOS_NEVER_TIMEOUT);
    for( int i = 0; i < MTB_MAX_NUM_OF_WEBSOCKET_CLIENTS; i++ )
    {
        if( websocket_client_handle_database[i].websocket_obj == websocket_obj )
        {
            websocket_client_handle_database[i].websocket_obj = NULL;
            websocket_client_handle_database[i].network_context = NULL;
            websocket_client_handle_count--;
            break;
        }
    }

    /* Reset server globals if this is the server being deleted */
    if( websocket_obj->role == MTB_WEBSOCKET_SERVER )
    {
        websocket_server_created = false;
        websocket_server_instance = NULL;
    }
    cy_rtos_set_mutex(&websocket_db_mutex);

    /* Free the object */
    free(websocket_obj);

    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_INFO, "WebSocket deleted successfully\n");
    return result;
}

cy_rslt_t mtb_websocket_connection_status( mtb_websocket_t websocket_handle, bool *is_connected )
{
    mtb_websocket_object_t *websocket_obj = NULL;
    cy_rslt_t result = CY_RSLT_SUCCESS;

    if( (websocket_handle == NULL) || (is_connected == NULL) )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_connection_status()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    websocket_obj = websocket_get_object_safe(websocket_handle);
    if (websocket_obj == NULL)
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid websocket handle in mtb_websocket_connection_status()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_INVALID_HANDLE;
    }

    *is_connected = (websocket_obj->state == MTB_WEBSOCKET_STATE_OPEN);

    websocket_release_object_safe(websocket_handle);
    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Connection status: %s\n", *is_connected ? "connected" : "disconnected");
    return result;
}

cy_rslt_t mtb_websocket_get_role( mtb_websocket_t websocket_handle, mtb_websocket_role_t *role )
{
    mtb_websocket_object_t *websocket_obj = NULL;
    cy_rslt_t result = CY_RSLT_SUCCESS;

    if( (websocket_handle == NULL) || (role == NULL) )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_get_role()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    websocket_obj = websocket_get_object_safe(websocket_handle);
    if (websocket_obj == NULL)
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid websocket handle in mtb_websocket_get_role()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_INVALID_HANDLE;
    }

    *role = websocket_obj->role;

    websocket_release_object_safe(websocket_handle);
    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "WebSocket role: %s\n",
                         (*role == MTB_WEBSOCKET_CLIENT) ? "client" : "server");
    return result;
}

cy_rslt_t mtb_websocket_get_number_of_clients( mtb_websocket_t websocket_handle, uint8_t *num_of_clients )
{
    mtb_websocket_object_t *websocket_obj = NULL;
    cy_rslt_t result = CY_RSLT_SUCCESS;

    if( (websocket_handle == NULL) || (num_of_clients == NULL) )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_get_number_of_clients()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    websocket_obj = websocket_get_object_safe(websocket_handle);
    if (websocket_obj == NULL)
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid websocket handle in mtb_websocket_get_number_of_clients()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_INVALID_HANDLE;
    }

    if( websocket_obj->role != MTB_WEBSOCKET_SERVER )
    {
        websocket_release_object_safe(websocket_handle);
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Function only applicable for server role\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    if( websocket_obj->server_clients )
    {
        *num_of_clients = websocket_obj->server_clients->active_client_count;
    }
    else
    {
        *num_of_clients = 0;
    }

    websocket_release_object_safe(websocket_handle);
    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Number of clients: %d\n", *num_of_clients);
    return result;
}

cy_rslt_t mtb_websocket_get_port( mtb_websocket_t websocket_handle, uint32_t *port )
{
    mtb_websocket_object_t *websocket_obj = NULL;
    cy_rslt_t result = CY_RSLT_SUCCESS;

    if( (websocket_handle == NULL) || (port == NULL) )
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Bad arguments to mtb_websocket_get_port()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_BADARG;
    }

    websocket_obj = websocket_get_object_safe(websocket_handle);
    if (websocket_obj == NULL)
    {
        mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_ERR, "Invalid websocket handle in mtb_websocket_get_port()\n");
        return MTB_RSLT_MODULE_WEBSOCKET_INVALID_HANDLE;
    }

    if( websocket_obj->role == MTB_WEBSOCKET_CLIENT )
    {
        *port = websocket_obj->server_info.port;
    }
    else
    {
        /* Server Role */
        if( websocket_obj->state == MTB_WEBSOCKET_STATE_LISTENING || websocket_obj->state == MTB_WEBSOCKET_STATE_OPEN )
        {
            *port = websocket_obj->server_info.port;
        }
        else
        {
            mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_WARNING, "WebSocket server is not in a state to provide port information\n");
            *port = 0;
        }
    }

    websocket_release_object_safe(websocket_handle);
    mtb_websocket_log_msg(CYLF_MIDDLEWARE, CY_LOG_DEBUG, "Port: %lu\n", (unsigned long)*port);
    return result;
}

#if defined(__cplusplus)
}
#endif
