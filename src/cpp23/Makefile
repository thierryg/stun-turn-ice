CXX      ?= g++
CXXFLAGS ?= -std=c++23 -O2 -Wall -Wextra
BIN       = bin
TARGETS   = $(BIN)/flow_table $(BIN)/stun_client $(BIN)/stun_server

all: $(TARGETS)

$(BIN):
	mkdir -p $(BIN)

$(BIN)/flow_table: flow_table.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) -o $@ $<

$(BIN)/stun_client: stun/stun_client.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) -o $@ $<

$(BIN)/stun_server: stun/stun_server.cpp | $(BIN)
	$(CXX) $(CXXFLAGS) -o $@ $<

clean:
	rm -rf $(BIN)

.PHONY: all clean
