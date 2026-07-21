################################################################################
# \file library.mk
# \version 1.0
#
# \brief
# This file contains the WebSocket library makefile configuration.
#
################################################################################
# \copyright
# Copyright 2020-2025, Cypress Semiconductor Corporation (an Infineon company) or
# an affiliate of Cypress Semiconductor Corporation.  All rights reserved.
#
# This software, including source code, documentation and related
# materials ("Software") is owned by Cypress Semiconductor Corporation
# or one of its affiliates ("Cypress") and is protected by and subject to
# worldwide patent protection (United States and foreign),
# United States copyright laws and international treaty provisions.
# Therefore, you may use this Software only as provided in the license
# agreement accompanying the software package from which you
# obtained this Software ("EULA").
################################################################################
# WSLAY library version
DEFINES+=WSLAY_VERSION="1.1.0"

# WSLAY library component
COMPONENTS+=WSLAY

# Check if target is big-endian or little-endian
# Most ARM Cortex-M processors are little-endian by default
DEFINES+=WEBSOCKET_LITTLE_ENDIAN

# Include conditional header definitions for wslay compatibility
# This will be included before wslay files to ensure functions are available
DEFINES+=WSLAY_NEEDS_NETORDER_FUNCS

################################################################################
# EOF
################################################################################
