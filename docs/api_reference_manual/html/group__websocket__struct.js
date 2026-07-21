var group__websocket__struct =
[
    [ "mtb_websocket_server_info_t", "structmtb__websocket__server__info__t.html", [
      [ "hostname", "structmtb__websocket__server__info__t.html#ac61f6ad525d2685a0909a225043c5dd9", null ],
      [ "hostname_len", "structmtb__websocket__server__info__t.html#a593415b879c3db65fc8fc392dc526e79", null ],
      [ "port", "structmtb__websocket__server__info__t.html#ad960e121dde4ddbfa26c47162318cb0b", null ]
    ] ],
    [ "mtb_websocket_sockaddr_t", "structmtb__websocket__sockaddr__t.html", [
      [ "port", "structmtb__websocket__sockaddr__t.html#a3ea329fa0803e70028822aa9ae2bd3db", null ],
      [ "ip_address", "structmtb__websocket__sockaddr__t.html#a2a32c80af1dd27129ed9a94335184a30", null ]
    ] ],
    [ "mtb_websocket_ssl_credentials_t", "structmtb__websocket__ssl__credentials__t.html", [
      [ "alpnprotos", "structmtb__websocket__ssl__credentials__t.html#af3bf144cf0812f5afb2ded106c5ca123", null ],
      [ "alpnprotoslen", "structmtb__websocket__ssl__credentials__t.html#aa7492e97dc1f2445680e2d64e5dcae46", null ],
      [ "sni_host_name", "structmtb__websocket__ssl__credentials__t.html#aa88105eed364b28b9e02a0d435ddce29", null ],
      [ "sni_host_name_size", "structmtb__websocket__ssl__credentials__t.html#a2186b446df255fcfb1636f832edbd64b", null ],
      [ "root_ca", "structmtb__websocket__ssl__credentials__t.html#a24731d4d018b79ba0e2207d5e9fd88e7", null ],
      [ "root_ca_size", "structmtb__websocket__ssl__credentials__t.html#adcd97c7101aabccbb3a5901141677345", null ],
      [ "root_ca_verify_mode", "structmtb__websocket__ssl__credentials__t.html#aa0302224d2ac0c1f714cb3cacd9f6b43", null ],
      [ "root_ca_location", "structmtb__websocket__ssl__credentials__t.html#ac6ab2862bac4bb6617dc64a09795caee", null ],
      [ "certificate", "structmtb__websocket__ssl__credentials__t.html#a45b19573d870f5907b747b1b5f08802d", null ],
      [ "certificate_size", "structmtb__websocket__ssl__credentials__t.html#adf3e71cf84257a5fe2409ce0b277c89b", null ],
      [ "private_key", "structmtb__websocket__ssl__credentials__t.html#ae593e1f8825edb46544103e214330825", null ],
      [ "private_key_size", "structmtb__websocket__ssl__credentials__t.html#ae8e41fd05a796d8622c3076fb8a8b7b3", null ],
      [ "cert_key_location", "structmtb__websocket__ssl__credentials__t.html#a1fa4723013e3a771b06c7fe5f8e77a51", null ]
    ] ],
    [ "mtb_websocket_client_info_t", "structmtb__websocket__client__info__t.html", [
      [ "client_handle", "structmtb__websocket__client__info__t.html#ae184477fbad6af65a6e981278d670b6f", null ],
      [ "client_id", "structmtb__websocket__client__info__t.html#a57a9e33348c0116916637176e2178578", null ],
      [ "client_address", "structmtb__websocket__client__info__t.html#a78ac2bbcb8301370e4ccc0d6b44e63a6", null ],
      [ "connect_time", "structmtb__websocket__client__info__t.html#a13b676924fac4edfe6b2eda45e4b4120", null ],
      [ "messages_sent", "structmtb__websocket__client__info__t.html#a9469f0ec5bbc757ff8d75e71d81f5a44", null ],
      [ "messages_received", "structmtb__websocket__client__info__t.html#a8e7e655cf7b6c9dacd567cfee3dcfb4a", null ],
      [ "bytes_sent", "structmtb__websocket__client__info__t.html#ad8818c6a7191b27d969bc309c6caa187", null ],
      [ "bytes_received", "structmtb__websocket__client__info__t.html#aeb2d63b8b6e106ff246de29c4201bcbe", null ],
      [ "client_state", "structmtb__websocket__client__info__t.html#a9bd94a3ad93952cfb8239f004bdfb8bd", null ],
      [ "is_active", "structmtb__websocket__client__info__t.html#a68997cadcc555e5553fb70bd9a19c97a", null ]
    ] ],
    [ "mtb_websocket_event_t", "structmtb__websocket__event__t.html", [
      [ "type", "structmtb__websocket__event__t.html#a1e50ae048ff358c8be70119bdb0c62e3", null ],
      [ "client_handle", "structmtb__websocket__event__t.html#aa4e874ed5dd1fb8f611e3a958f23e01f", null ],
      [ "client_id", "structmtb__websocket__event__t.html#a330618976799225acae3c80da513c02e", null ],
      [ "data", "structmtb__websocket__event__t.html#a42136fe9f608c084967fbdc1ec7d20a8", null ],
      [ "length", "structmtb__websocket__event__t.html#a38a8dc95f00b6acb86adf5f1fe6db956", null ],
      [ "msg_type", "structmtb__websocket__event__t.html#a1784ee01b8942b52934fcdcb621c78ad", null ],
      [ "message", "structmtb__websocket__event__t.html#a0822d01f60187776ca5b0e49ba446ea9", null ],
      [ "code", "structmtb__websocket__event__t.html#a1b28f8a1a7371bb609c21a1e2f7b9a44", null ],
      [ "reason", "structmtb__websocket__event__t.html#aded322b5de8b7eb2d5777c93f3185f4d", null ],
      [ "reason_length", "structmtb__websocket__event__t.html#a0ee92eb8d4b8df32838cbcc1980e105a", null ],
      [ "close", "structmtb__websocket__event__t.html#a7b665829ffd498deab0e65c8dacc0085", null ],
      [ "error_code", "structmtb__websocket__event__t.html#a03a468e6098272e29b42c77ae3688dcd", null ],
      [ "description", "structmtb__websocket__event__t.html#ac7e8b99011c0411d0fb79670c2b7d281", null ],
      [ "error", "structmtb__websocket__event__t.html#a93a4d39544ded6ac5d4bf081e0e4acef", null ],
      [ "client_connection", "structmtb__websocket__event__t.html#acca7b85ee6038cd34326c4144eb59675", null ],
      [ "ping_pong", "structmtb__websocket__event__t.html#ad3b10787ef76380aea807021c930f46e", null ],
      [ "old_state", "structmtb__websocket__event__t.html#ac291ec3e14317466543e83d237fde283", null ],
      [ "new_state", "structmtb__websocket__event__t.html#abf8e2c2e9eb5c8d67e6003011bb52197", null ],
      [ "state_change", "structmtb__websocket__event__t.html#a3898409646e0e1a311ce81e6802475b8", null ]
    ] ],
    [ "mtb_websocket_role_t", "group__websocket__struct.html#ga1a8680fe3d86493d1ceed108c4ba14b6", [
      [ "MTB_WEBSOCKET_CLIENT", "group__websocket__struct.html#gga1a8680fe3d86493d1ceed108c4ba14b6a67c38c4947592ab3fa40e7f466c244d0", null ],
      [ "MTB_WEBSOCKET_SERVER", "group__websocket__struct.html#gga1a8680fe3d86493d1ceed108c4ba14b6aafcc44832bac9994e0f822f10dec53b2", null ]
    ] ],
    [ "mtb_websocket_event_type_t", "group__websocket__struct.html#ga10bd0232044c2fca3fb487332422d6a9", [
      [ "MTB_WEBSOCKET_EVENT_CONNECTED", "group__websocket__struct.html#gga10bd0232044c2fca3fb487332422d6a9a7bce63f97ad5771294149208abc2dd5d", null ],
      [ "MTB_WEBSOCKET_EVENT_CLOSE", "group__websocket__struct.html#gga10bd0232044c2fca3fb487332422d6a9aa0da57f61ad3f6d45b6dd15b3898651b", null ],
      [ "MTB_WEBSOCKET_EVENT_MESSAGE", "group__websocket__struct.html#gga10bd0232044c2fca3fb487332422d6a9a02229c7b984ff366ffcb6cd719ecdd32", null ],
      [ "MTB_WEBSOCKET_EVENT_PING", "group__websocket__struct.html#gga10bd0232044c2fca3fb487332422d6a9a92a108463285fd04b90fc97b28ee8ba4", null ],
      [ "MTB_WEBSOCKET_EVENT_PONG", "group__websocket__struct.html#gga10bd0232044c2fca3fb487332422d6a9add6d1491b8ecb92eea51b21ff9f46925", null ],
      [ "MTB_WEBSOCKET_EVENT_ERROR", "group__websocket__struct.html#gga10bd0232044c2fca3fb487332422d6a9a375b00cfc315048b265c1d180a0eabfa", null ],
      [ "MTB_WEBSOCKET_EVENT_SERVER_STARTED", "group__websocket__struct.html#gga10bd0232044c2fca3fb487332422d6a9a6c767ecebf3f9c404cce15f14f4e14d8", null ],
      [ "MTB_WEBSOCKET_EVENT_CLIENT_ACCEPTED", "group__websocket__struct.html#gga10bd0232044c2fca3fb487332422d6a9afb7cb42c1f3abb6fdf417f20bcc824a0", null ],
      [ "MTB_WEBSOCKET_EVENT_BROADCAST_COMPLETE", "group__websocket__struct.html#gga10bd0232044c2fca3fb487332422d6a9a2ef6889a944c45b7e3624fd5187d8818", null ],
      [ "MTB_WEBSOCKET_EVENT_CLIENT_DISCONNECTED", "group__websocket__struct.html#gga10bd0232044c2fca3fb487332422d6a9ab87677dffd0d28de0e17c63140c52646", null ],
      [ "MTB_WEBSOCKET_EVENT_SERVER_STOPPED", "group__websocket__struct.html#gga10bd0232044c2fca3fb487332422d6a9a49792d27880be65e5df1dff165f635aa", null ],
      [ "MTB_WEBSOCKET_EVENT_STATE_CHANGE", "group__websocket__struct.html#gga10bd0232044c2fca3fb487332422d6a9a777275d45601b7fc560ed865e59cf17b", null ]
    ] ],
    [ "mtb_websocket_state_t", "group__websocket__struct.html#gae58fbe13ff3dcad64a0f016c6c97b243", [
      [ "MTB_WEBSOCKET_STATE_INIT", "group__websocket__struct.html#ggae58fbe13ff3dcad64a0f016c6c97b243a06c91b3a43b3e94325a1b5d730f81410", null ],
      [ "MTB_WEBSOCKET_STATE_CONNECTING", "group__websocket__struct.html#ggae58fbe13ff3dcad64a0f016c6c97b243aa0c26c6afa0b10cb0e66c58f64518cb9", null ],
      [ "MTB_WEBSOCKET_STATE_HANDSHAKE", "group__websocket__struct.html#ggae58fbe13ff3dcad64a0f016c6c97b243a3d3ec14a0545ed4e3a04aec1624ecd40", null ],
      [ "MTB_WEBSOCKET_STATE_OPEN", "group__websocket__struct.html#ggae58fbe13ff3dcad64a0f016c6c97b243af7590061e2d9aca8b618534187886bee", null ],
      [ "MTB_WEBSOCKET_STATE_CLOSING", "group__websocket__struct.html#ggae58fbe13ff3dcad64a0f016c6c97b243a946f5bee0c25fa8782a44b5f2ba7cb1a", null ],
      [ "MTB_WEBSOCKET_STATE_CLOSED", "group__websocket__struct.html#ggae58fbe13ff3dcad64a0f016c6c97b243a2cab243db4bc65ee93f1954da719e50e", null ],
      [ "MTB_WEBSOCKET_STATE_LISTENING", "group__websocket__struct.html#ggae58fbe13ff3dcad64a0f016c6c97b243ae63bd66c980354c83391cbe5fe16f35d", null ],
      [ "MTB_WEBSOCKET_STATE_ACCEPTING", "group__websocket__struct.html#ggae58fbe13ff3dcad64a0f016c6c97b243afab31f541e377869da0f2696a626a336", null ],
      [ "MTB_WEBSOCKET_STATE_ERROR", "group__websocket__struct.html#ggae58fbe13ff3dcad64a0f016c6c97b243aefc7d6a137eb3483244a403f21996b35", null ]
    ] ],
    [ "mtb_websocket_status_code_t", "group__websocket__struct.html#gae1dd4147359c0b7bcadb78a9932e03ef", [
      [ "MTB_WEBSOCKET_NORMAL_CLOSURE", "group__websocket__struct.html#ggae1dd4147359c0b7bcadb78a9932e03efa7b4fd2fd38fc2a2641f7481c4136df28", null ],
      [ "MTB_WEBSOCKET_GOING_AWAY", "group__websocket__struct.html#ggae1dd4147359c0b7bcadb78a9932e03efa011e3ca55283aba70ab7a4c973500ec1", null ],
      [ "MTB_WEBSOCKET_PROTOCOL_ERROR", "group__websocket__struct.html#ggae1dd4147359c0b7bcadb78a9932e03efa690b442ff862c2ce6154922def4372aa", null ],
      [ "MTB_WEBSOCKET_UNSUPPORTED_DATA", "group__websocket__struct.html#ggae1dd4147359c0b7bcadb78a9932e03efa73f552e2c7281bd9d558f382b34d1e6a", null ],
      [ "MTB_WEBSOCKET_NO_STATUS_RCVD", "group__websocket__struct.html#ggae1dd4147359c0b7bcadb78a9932e03efaccabd3f7092801c3097829f03fe3aeb1", null ],
      [ "MTB_WEBSOCKET_ABNORMAL_CLOSURE", "group__websocket__struct.html#ggae1dd4147359c0b7bcadb78a9932e03efa3cf36bf600b0890ba075cc2e60047c19", null ],
      [ "MTB_WEBSOCKET_INVALID_FRAME_PAYLOAD_DATA", "group__websocket__struct.html#ggae1dd4147359c0b7bcadb78a9932e03efa1c53600c53febda13e8ba3c468b75937", null ],
      [ "MTB_WEBSOCKET_POLICY_VIOLATION", "group__websocket__struct.html#ggae1dd4147359c0b7bcadb78a9932e03efa1a63f1538cfcab7a7d78f80bceb8cca1", null ],
      [ "MTB_WEBSOCKET_MESSAGE_TOO_BIG", "group__websocket__struct.html#ggae1dd4147359c0b7bcadb78a9932e03efad880b127e47cdbb509aa5ca8e36dafa7", null ],
      [ "MTB_WEBSOCKET_MANDATORY_EXT", "group__websocket__struct.html#ggae1dd4147359c0b7bcadb78a9932e03efa244009270d46a4746ec14023a13f1624", null ],
      [ "MTB_WEBSOCKET_INTERNAL_SERVER_ERROR", "group__websocket__struct.html#ggae1dd4147359c0b7bcadb78a9932e03efa05588826634531b64354cd0c1e20d370", null ],
      [ "MTB_WEBSOCKET_TLS_HANDSHAKE", "group__websocket__struct.html#ggae1dd4147359c0b7bcadb78a9932e03efa0a2471aa31df0ea2a3273c0e4f6ec58a", null ]
    ] ],
    [ "mtb_websocket_msg_type_t", "group__websocket__struct.html#gaeb280e941fa4a85ea580b1727ca9ebb2", [
      [ "MTB_WEBSOCKET_MSG_CONTINUATION_FRAME", "group__websocket__struct.html#ggaeb280e941fa4a85ea580b1727ca9ebb2a543cd65032014b41bdfd26ae39ed25fa", null ],
      [ "MTB_WEBSOCKET_MSG_TEXT", "group__websocket__struct.html#ggaeb280e941fa4a85ea580b1727ca9ebb2abc4c185dd033c4e81e1051b55404f65e", null ],
      [ "MTB_WEBSOCKET_MSG_BINARY", "group__websocket__struct.html#ggaeb280e941fa4a85ea580b1727ca9ebb2a6051411189906bd6a79d4d572a728ba9", null ],
      [ "MTB_WEBSOCKET_MSG_CLOSE", "group__websocket__struct.html#ggaeb280e941fa4a85ea580b1727ca9ebb2a1fa9aa2a14be7f6617531653c47ede43", null ],
      [ "MTB_WEBSOCKET_MSG_PING", "group__websocket__struct.html#ggaeb280e941fa4a85ea580b1727ca9ebb2a4e3c1ec5d9e0152f3af6ac4aba485f1f", null ],
      [ "MTB_WEBSOCKET_MSG_PONG", "group__websocket__struct.html#ggaeb280e941fa4a85ea580b1727ca9ebb2a4821d3c1270ae046d400451b7629d372", null ]
    ] ],
    [ "mtb_websocket_rootca_verify_mode_t", "group__websocket__struct.html#ga98bae0c54e5fcf85655288e647988ce1", [
      [ "MTB_WEBSOCKET_ROOTCA_VERIFY_REQUIRED", "group__websocket__struct.html#gga98bae0c54e5fcf85655288e647988ce1af08b0ebd8527f0a77eb852fdcb993776", null ],
      [ "MTB_WEBSOCKET_ROOTCA_VERIFY_NONE", "group__websocket__struct.html#gga98bae0c54e5fcf85655288e647988ce1ac153b60de9577d60c3c413d99c49b658", null ],
      [ "MTB_WEBSOCKET_ROOTCA_VERIFY_OPTIONAL", "group__websocket__struct.html#gga98bae0c54e5fcf85655288e647988ce1a212e6efd947630e61f80913d1d5ccaf8", null ]
    ] ],
    [ "mtb_websocket_cert_key_location_t", "group__websocket__struct.html#gaf0489b2db9f75d45ab0953f5b66db835", [
      [ "MTB_WEBSOCKET_CERT_KEY_LOCATION_RAM", "group__websocket__struct.html#ggaf0489b2db9f75d45ab0953f5b66db835a9f4aa0500371f3129b912eef2c53ede6", null ]
    ] ]
];