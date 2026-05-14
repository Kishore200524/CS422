# ─────────────────────────────────────────────────────────────────────────────
# Minimal Out-of-Tree Makefile for rsa_keyfinder
# ─────────────────────────────────────────────────────────────────────────────

# Default PIN installation path (overridden by the bash script if needed)
PIN_ROOT ?= $(HOME)/pin-external-4.1-99687-gd9b8f822c-gcc-linux

# CRITICAL: PIN needs CONFIG_ROOT defined to find its internal makefiles
CONFIG_ROOT := $(PIN_ROOT)/source/tools/Config

# Define the name of your tool (without the .cpp extension)
TOOL_ROOTS := rsa_keyfinder

# Include the standard PIN build infrastructure
include $(CONFIG_ROOT)/makefile.config
include $(CONFIG_ROOT)/makefile.default.rules