# Zero-dependency Makefile for macOS (clang++) and Linux (g++ / clang++).
# Usage:
#   make CXX=g++
#   make CXX=clang++ SANITIZERS=1
#   make CXX=g++ header-check

CXX ?= clang++
BUILD_DIR ?= build/make
SANITIZERS ?= 0
OPTFLAGS ?= -O2

CXXFLAGS := -std=c++20 $(OPTFLAGS) -Wall -Wextra -Wpedantic -Wconversion -Wshadow -pthread -Iinclude
LDFLAGS := -pthread

ifeq ($(SANITIZERS),1)
    CXXFLAGS += -g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer
    LDFLAGS += -fsanitize=address,undefined
endif

HEADERS := $(wildcard include/field_engine/*.hpp)
SRCS := $(wildcard src/*.cpp)
OBJS := $(patsubst src/%.cpp,$(BUILD_DIR)/obj/%.o,$(SRCS))
LIB := $(BUILD_DIR)/libfield_engine.a

.PHONY: all lib header-check clean

all: lib

lib: $(OBJS)
ifeq ($(strip $(SRCS)),)
	@echo "No src/*.cpp files present yet (header-only scaffold stage). Run 'make header-check' to verify headers."
else
	@mkdir -p $(BUILD_DIR)
	ar rcs $(LIB) $(OBJS)
	@echo "Built $(LIB)"
endif

$(BUILD_DIR)/obj/%.o: src/%.cpp $(HEADERS)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

header-check:
	@for h in $(HEADERS); do \
		echo "Checking $$h"; \
		printf '#include "%s"\n' "$$h" | $(CXX) $(CXXFLAGS) -x c++ -fsyntax-only - || exit 1; \
	done
	@echo "All headers passed syntax check with $(CXX)."

clean:
	rm -rf $(BUILD_DIR)
