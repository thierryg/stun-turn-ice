CC      ?= cc
CFLAGS  ?= -std=c11 -O2 -Wall -Wextra
BIN      = bin
TARGETS  = $(BIN)/ttl_probe $(BIN)/stun_client $(BIN)/stun_server

all: $(TARGETS)

$(BIN):
	mkdir -p $(BIN)

$(BIN)/ttl_probe: ttl_probe.c | $(BIN)
	$(CC) $(CFLAGS) -o $@ $<

$(BIN)/stun_client: stun/stun_client.c | $(BIN)
	$(CC) $(CFLAGS) -o $@ $<

$(BIN)/stun_server: stun/stun_server.c | $(BIN)
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -rf $(BIN)

.PHONY: all clean
