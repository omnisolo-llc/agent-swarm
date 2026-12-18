# SPDX-License-Identifier: Apache-2.0
CC = gcc
CFLAGS ?= -O2
CFLAGS += -shared -fPIC -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -Wall -Wextra -Werror
LDFLAGS += -Wl,-z,relro,-z,now
LDLIBS = -ldl -pthread

.PHONY: all clean

all: egress_guard.so

egress_guard.so: egress_guard.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

clean:
	rm -f egress_guard.so
