# Zero-dependency Makefile for macOS (clang++) and Linux (g++ / clang++).
# Usage:
#   make all
#   make test
#   make asan-test
#   make header-check
#   make CXX=g++ test
#   make clean

CXX ?= clang++
SANITIZERS ?= 0
OPTFLAGS ?= -O2

CXX_TAG := $(subst /,_,$(subst +,p,$(notdir $(firstword $(CXX)))))
ifeq ($(SANITIZERS),1)
    MODE_TAG := asan
else
    MODE_TAG := release
endif
BUILD_ROOT ?= build
ifeq ($(strip $(BUILD_ROOT)),)
$(error BUILD_ROOT must not be empty)
endif
ifneq ($(words $(BUILD_ROOT)),1)
$(error BUILD_ROOT must not contain whitespace)
endif
ifeq ($(strip $(BUILD_ROOT)),/)
$(error BUILD_ROOT must not be /)
endif
BUILD_DIR ?= $(BUILD_ROOT)/make-$(CXX_TAG)-$(MODE_TAG)

CXXFLAGS := -std=c++20 $(OPTFLAGS) -Wall -Wextra -Wpedantic -Wconversion -Wshadow -Werror -pthread -Iinclude
LDFLAGS := -pthread

ifeq ($(SANITIZERS),1)
    CXXFLAGS += -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer
    LDFLAGS += -fsanitize=address,undefined
endif

HEADERS := $(wildcard include/field_engine/*.hpp)
SRCS := $(wildcard src/*.cpp)
OBJS := $(patsubst src/%.cpp,$(BUILD_DIR)/obj/%.o,$(SRCS))
LIB := $(BUILD_DIR)/libfield_engine.a
TEST_SRCS := $(wildcard tests/*.cpp)
TEST_BIN := $(BUILD_DIR)/field_engine_tests
NODE_BIN := $(BUILD_DIR)/field_engine_node
BENCH_BIN := $(BUILD_DIR)/field_engine_bench

.PHONY: all lib test asan-test benchmarks bench header-check clean

all: lib $(TEST_BIN) $(NODE_BIN) $(BENCH_BIN)

lib: $(LIB)

$(LIB): $(OBJS)
	@mkdir -p $(BUILD_DIR)
	ar rcs $(LIB) $(OBJS)
	@echo "Built $(LIB)"

$(BUILD_DIR)/obj/%.o: src/%.cpp $(HEADERS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(TEST_BIN): $(LIB) $(TEST_SRCS) $(HEADERS)
	@mkdir -p $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) $(TEST_SRCS) $(LIB) -o $@ $(LDFLAGS)
	@echo "Built $(TEST_BIN)"

$(NODE_BIN): $(LIB) benchmarks/field_engine_node.cpp $(HEADERS)
	@mkdir -p $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) benchmarks/field_engine_node.cpp $(LIB) -o $@ $(LDFLAGS)
	@echo "Built $(NODE_BIN)"

$(BENCH_BIN): $(LIB) benchmarks/bench_field_engine.cpp $(HEADERS)
	@mkdir -p $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) benchmarks/bench_field_engine.cpp $(LIB) -o $@ $(LDFLAGS)
	@echo "Built $(BENCH_BIN)"

benchmarks: $(NODE_BIN) $(BENCH_BIN)

bench: $(NODE_BIN) $(BENCH_BIN)
	$(BENCH_BIN) --bench all

test: $(TEST_BIN)
	$(TEST_BIN)

asan-test:
	$(MAKE) CXX="$(CXX)" BUILD_ROOT="$(BUILD_ROOT)" SANITIZERS=1 OPTFLAGS="-O1 -g" test

header-check:
	@for h in $(HEADERS); do \
		echo "Checking $$h"; \
		printf '#include "%s"\n' "$$h" | $(CXX) $(CXXFLAGS) -x c++ -fsyntax-only - || exit 1; \
	done
	@echo "All headers passed syntax check with $(CXX)."

clean:
	rm -rf -- "$(BUILD_ROOT)/make" "$(BUILD_ROOT)"/make-*
