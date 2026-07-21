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

/** @file mtb_websocket_internal.h
 *  Internal definitions and structures shared between WebSocket modules
 */

#pragma once

#include "mtb_websocket.h"
#include "cyabs_rtos.h"
#include "cy_result_mw.h"
#include "cy_secure_sockets.h"
#include "cy_log.h"
#include "wslay.h"
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

#if defined(__cplusplus)
extern "C" {
#endif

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
#define MTB_WEBSOCKET_MAGIC_HEADER                           ( 0xbdefacbd )
#define MTB_WEBSOCKET_MAGIC_FOOTER                           ( 0xefbcdbfd )

#ifndef MTB_WEBSOCKET_EVENT_THREAD_PRIORITY
#define MTB_WEBSOCKET_EVENT_THREAD_PRIORITY                  ( CY_RTOS_PRIORITY_NORMAL )
#endif

#ifndef MTB_WEBSOCKET_EVENT_QUEUE_SIZE
#define MTB_WEBSOCKET_EVENT_QUEUE_SIZE                       ( 30U )
#endif

#ifndef MTB_WEBSOCKET_EVENT_QUEUE_TIMEOUT_IN_MSEC
#define MTB_WEBSOCKET_EVENT_QUEUE_TIMEOUT_IN_MSEC            ( 100UL )
#endif

/* WebSocket handshake constants */
#define MTB_WEBSOCKET_GUID                                   "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
#define MTB_WEBSOCKET_KEY_LENGTH                             16
#define MTB_WEBSOCKET_BASE64_KEY_LENGTH                      24
#define MTB_WEBSOCKET_ACCEPT_KEY_LENGTH                      28
#define MTB_WEBSOCKET_HTTP_REQUEST_MAX_SIZE                  512
#define MTB_WEBSOCKET_HTTP_RESPONSE_MAX_SIZE                 1024

/* Magic number macros */
#define MTB_WEBSOCKET_PING_PAYLOAD_MAX_SIZE                  125
#define MTB_WEBSOCKET_SHA1_HASH_SIZE                         20
#define MTB_WEBSOCKET_SHA1_HASH_BITS                         160
#define MTB_WEBSOCKET_SHA1_HASH_WORDS                        5
#define MTB_WEBSOCKET_GUID_LENGTH                            36
#define MTB_WEBSOCKET_BASE64_CHAR_MASK                       63
#define MTB_WEBSOCKET_HTTP_SWITCHING_PROTOCOLS               101

#if MTB_WEBSOCKET_ENABLE_STATISTICS
/* Frame tracking structure for statistics */
typedef struct {
    size_t current_frame_bytes;     /* Bytes received in current frame */
    size_t current_frame_chunks;    /* Chunks received in current frame */
    size_t total_frames_received;   /* Total frames received */
    size_t total_bytes_received;    /* Total bytes received across all frames */
    size_t total_chunks_received;   /* Total chunks received across all frames */
    uint8_t current_frame_opcode;   /* Opcode of current frame being received */
    bool frame_in_progress;         /* Flag indicating if frame reception is in progress */
} mtb_websocket_frame_stats_t;

/* Global frame statistics */
extern mtb_websocket_frame_stats_t websocket_frame_stats;
#endif

/******************************************************
 *                   Enumerations
 ******************************************************/
typedef enum mtb_websocket_socket_event
{
    MTB_WEBSOCKET_SOCKET_EVENT_CONNECT                   = 0,
    MTB_WEBSOCKET_SOCKET_EVENT_DATA_RECEIVE              = 1,
    MTB_WEBSOCKET_SOCKET_EVENT_DISCONNECT                = 2,
    MTB_WEBSOCKET_SOCKET_EVENT_EXIT_THREAD               = 3,
    MTB_WEBSOCKET_SOCKET_EVENT_ERROR                     = 4,
    MTB_WEBSOCKET_SOCKET_EVENT_PING                      = 5,
    MTB_WEBSOCKET_SOCKET_EVENT_PONG                      = 6,
    MTB_WEBSOCKET_SOCKET_EVENT_CLIENT_CONNECT            = 7,
    MTB_WEBSOCKET_SOCKET_EVENT_CLIENT_DISCONNECT         = 8,
    MTB_WEBSOCKET_SOCKET_EVENT_STATE_CHANGE              = 9,
    MTB_WEBSOCKET_SOCKET_EVENT_CLIENT_ACCEPTED           = 10,
    MTB_WEBSOCKET_SOCKET_EVENT_CLIENT_MESSAGE            = 11,
    MTB_WEBSOCKET_SOCKET_EVENT_SERVER_STARTED            = 12,
    MTB_WEBSOCKET_SOCKET_EVENT_SERVER_STOPPED            = 13,
    MTB_WEBSOCKET_SOCKET_EVENT_BROADCAST_COMPLETE        = 14
} mtb_websocket_socket_event_t;

/******************************************************
 *                 Type Definitions
 ******************************************************/

/* Server client management structure */
typedef struct mtb_websocket_server_clients
{
    mtb_websocket_client_info_t         clients[MTB_WEBSOCKET_MAX_CLIENTS_PER_SERVER];
    uint8_t                             active_client_count;
    cy_mutex_t                          client_list_mutex;
} mtb_websocket_server_clients_t;

typedef struct mtb_websocket_object
{
    uint32_t                            websocket_magic_header;
    mtb_websocket_nw_context_t          network_context;
    mtb_websocket_nw_ssl_credentials_t  security;
    bool                                is_security_configured;
    mtb_websocket_nw_server_info_t      server_info;
    mtb_websocket_role_t                role;
    mtb_websocket_state_t               state;
    mtb_websocket_callback_t            user_callback;
    wslay_event_context_ptr             client_event_context;
    void                                *user_data;
    cy_mutex_t                          process_mutex;
    uint32_t                            ref_count;             /* Reference count for thread safety */
    bool                                is_being_deleted;      /* Flag to prevent new operations during deletion */
    mtb_websocket_server_clients_t      *server_clients;       /* Server client management (NULL for client role) */
    mtb_websocket_sockaddr_t            client_address;        /* Client address (for server-side client objects) */
    bool                                has_client_address;    /* Flag indicating if client_address is valid */
    uint32_t                            websocket_magic_footer;
} mtb_websocket_object_t;

typedef struct mtb_websocket_data_base
{
    mtb_websocket_object_t              *websocket_obj;
    mtb_websocket_nw_context_t          *network_context;
} mtb_websocket_data_base_t;

typedef struct mtb_websocket_callback_event
{
    mtb_websocket_socket_event_t        socket_event;
    mtb_websocket_t                     websocket_handle;
    uint8_t                             retry_count;  /* Tracks re-queue attempts for backoff */
    union
    {
        struct
        {
            cy_rslt_t error_code;
            const char *description;
        } error_info;
        struct
        {
            uint8_t *data;
            size_t length;
        } ping_pong_data;
        struct
        {
            mtb_websocket_state_t old_state;
            mtb_websocket_state_t new_state;
        } state_info;
        struct
        {
            mtb_websocket_t client_handle;
            uint8_t client_id;
            mtb_websocket_sockaddr_t client_address;
        } client_info;
        struct
        {
            mtb_websocket_t client_handle;
            uint8_t client_id;
            uint8_t *message_data;
            size_t message_length;
            mtb_websocket_msg_type_t message_type;
        } client_message_info;
        struct
        {
            uint8_t clients_count;
            cy_rslt_t broadcast_result;
        } broadcast_info;
    };
} mtb_websocket_callback_event_t;

/******************************************************
 *                Global Variables
 ******************************************************/
extern mtb_websocket_data_base_t websocket_client_handle_database[MTB_MAX_NUM_OF_WEBSOCKET_CLIENTS];
extern mtb_websocket_object_t    *websocket_server_instance;
extern uint8_t                   websocket_client_handle_count;
extern bool                      websocket_server_created;
extern cy_mutex_t                websocket_db_mutex;
extern bool                      websocket_lib_init_status;
extern bool                      websocket_db_mutex_init_status;
extern cy_thread_t               websocket_event_process_thread;
extern cy_queue_t                websocket_event_queue;

/* WSLAY callbacks */
extern struct wslay_event_callbacks ws_client_callbacks;

/******************************************************
 *           Internal Function Declarations
 ******************************************************/

/* Thread-safe object management */
bool is_websocket_obj_valid( mtb_websocket_t handle );
mtb_websocket_object_t* websocket_get_object_safe( mtb_websocket_t handle );
void websocket_release_object_safe( mtb_websocket_t handle );
cy_rslt_t websocket_change_state_safe( mtb_websocket_t handle, mtb_websocket_state_t new_state );

/* Event processing */
void websocket_event_processing_thread( cy_thread_arg_t arg );

/* Network callbacks */
cy_rslt_t websocket_network_disconnect_callback( cy_socket_t socket_handle, void *arg );
cy_rslt_t websocket_network_receive_callback( cy_socket_t socket_handle, void *arg );
void websocket_network_disconnect_callback_client( void *user_data );
void websocket_network_receive_callback_client( void *user_data );

/* Event callbacks */
void call_registered_event_callbacks( mtb_websocket_t handle, const mtb_websocket_event_t *event );

/* Utility functions */
void websocket_generate_key( char *key_base64 );
void websocket_base64_encode( const uint8_t *input, size_t input_len, char *output );
cy_rslt_t websocket_validate_response( const char *response, const char *expected_accept );
void websocket_sha1( const uint8_t *input, size_t input_len, uint8_t *output );
void websocket_calculate_accept_key( const char *websocket_key, char *accept_key );

/* State management */
cy_rslt_t websocket_notify_state_change( mtb_websocket_t handle, mtb_websocket_state_t new_state );
cy_rslt_t websocket_notify_error( mtb_websocket_t handle, cy_rslt_t error_code, const char *description );
bool websocket_is_valid_state_transition( mtb_websocket_state_t from_state, mtb_websocket_state_t to_state, mtb_websocket_role_t role );
bool websocket_can_send_data( mtb_websocket_state_t state );
bool websocket_can_receive_data( mtb_websocket_state_t state );
/* WSLAY callback functions */
int websocket_genmask_callback( wslay_event_context_ptr ctx, uint8_t *buf, size_t len, void *user_data );
ssize_t websocket_send_callback( wslay_event_context_ptr ctx, const uint8_t *data, size_t len, int flags, void *user_data );
ssize_t websocket_receive_callback( wslay_event_context_ptr ctx, uint8_t *data, size_t len, int flags, void *user_data );
void websocket_frame_receive_start_callback( wslay_event_context_ptr ctx, const struct wslay_event_on_frame_recv_start_arg *arg, void *user_data );
void websocket_frame_receive_chunk_callback( wslay_event_context_ptr ctx, const struct wslay_event_on_frame_recv_chunk_arg *arg, void *user_data );
void websocket_frame_receive_end_callback( wslay_event_context_ptr ctx, void *user_data );
void websocket_message_receive_callback( wslay_event_context_ptr ctx, const struct wslay_event_on_msg_recv_arg *arg, void *user_data );

/* Server connection management */
cy_rslt_t mtb_websocket_server_process_client_data(mtb_websocket_t client_handle );

/* Internal server client management functions */
cy_rslt_t websocket_server_init_client_management( mtb_websocket_t server_handle );
cy_rslt_t websocket_server_add_client( mtb_websocket_t server_handle, mtb_websocket_t client_handle, mtb_websocket_sockaddr_t *client_address, uint8_t *client_id );
cy_rslt_t websocket_server_remove_client( mtb_websocket_t server_handle, mtb_websocket_t client_handle );
mtb_websocket_client_info_t* websocket_server_find_client( mtb_websocket_t server_handle, mtb_websocket_t client_handle );
cy_rslt_t websocket_server_cleanup_client_management( mtb_websocket_t server_handle );
cy_rslt_t websocket_notify_client_accepted( mtb_websocket_t server_handle, mtb_websocket_t client_handle, mtb_websocket_sockaddr_t *client_address, uint8_t client_id );
cy_rslt_t websocket_notify_client_message( mtb_websocket_t server_handle, mtb_websocket_t client_handle, uint8_t *data, size_t length, mtb_websocket_msg_type_t msg_type );

#if defined(__cplusplus)
}
#endif
