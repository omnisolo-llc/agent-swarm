# SPDX-License-Identifier: Apache-2.0
CC = gcc
CFLAGS ?= -O2
CFLAGS += -shared -fPIC -Wall -Wextra -Werror
LDLIBS = -ldl

.PHONY: all clean

all: egress_guard.so

egress_guard.so: egress_guard.c
	$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)

clean:
	rm -f egress_guard.so
