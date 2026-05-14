# ─────────────────────────────────────────────────────────────────────────────
# Makefile for rsa_keyfinder PIN tool
#
# Usage:
#   make PIN_ROOT=/path/to/pin
#
# If PIN_ROOT is already exported in your shell, just run:
#   make
# ─────────────────────────────────────────────────────────────────────────────

# ── Default PIN installation paths to check ──────────────────────────────────
PIN_ROOT ?= $(HOME)/pin

# ── Sanity check ─────────────────────────────────────────────────────────────
ifeq ($(wildcard $(PIN_ROOT)/source/tools/Config/makefile.config),)
  $(error PIN_ROOT=$(PIN_ROOT) does not look like a valid PIN installation. \
          Set PIN_ROOT to the directory where you extracted Intel PIN.)
endif

# ── Include the standard PIN build infrastructure ────────────────────────────
include $(PIN_ROOT)/source/tools/Config/makefile.config
include $(PIN_ROOT)/source/tools/Config/makefile.default.rules

# ── Tool name ────────────────────────────────────────────────────────────────
TOOL_ROOTS := rsa_keyfinder

# PIN tools are shared objects
$(OBJDIR)rsa_keyfinder$(PINTOOL_SUFFIX): $(OBJDIR)rsa_keyfinder$(OBJ_SUFFIX)
	$(LINKER) $(TOOL_LDFLAGS) $(LINK_EXE)$@ $< $(TOOL_LPATHS) $(TOOL_LIBS)

$(OBJDIR)rsa_keyfinder$(OBJ_SUFFIX): rsa_keyfinder.cpp
	$(CXX) $(TOOL_CXXFLAGS) $(COMP_OBJ)$@ $<

# ── Convenience targets ───────────────────────────────────────────────────────
.PHONY: all clean

all: $(OBJDIR)rsa_keyfinder$(PINTOOL_SUFFIX)

clean:
	-rm -rf $(OBJDIR) key.txt pin_output.log
