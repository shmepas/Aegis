CC ?= gcc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wpedantic -Werror \
	-fstack-protector-strong -fPIE -fvisibility=hidden \
	-ffunction-sections -fdata-sections
LDFLAGS ?= -pie -Wl,--gc-sections -Wl,-z,relro -Wl,-z,now \
	-Wl,-z,noexecstack -Wl,--build-id=sha1 -s

.PHONY: all clean self-test

all: aegis-fanotify-guard

aegis-fanotify-guard: aegis_fanotify_guard.c
	$(CC) $(CFLAGS) $< $(LDFLAGS) -o $@

self-test: aegis-fanotify-guard
	./aegis-fanotify-guard --self-test

clean:
	rm -f aegis-fanotify-guard
