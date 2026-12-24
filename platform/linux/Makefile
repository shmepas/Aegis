CC ?= gcc
CFLAGS ?= -O2 -std=c11 -Wall -Wextra -Wpedantic -Werror

.PHONY: all clean self-test

all: aegis-fanotify-guard

aegis-fanotify-guard: aegis_fanotify_guard.c
	$(CC) $(CFLAGS) $< -o $@

self-test: aegis-fanotify-guard
	./aegis-fanotify-guard --self-test

clean:
	rm -f aegis-fanotify-guard
