CC      = gcc
CFLAGS  = -std=c99 -Wall -Wextra -Werror -O2 -Isrc -fsanitize=address
LDFLAGS = -fsanitize=address

HOST_BIN = build/opcua_host

# avr-size ships with the Arduino AVR toolchain but is not always on PATH.
AVR_SIZE := $(firstword $(wildcard $(HOME)/.arduino15/packages/arduino/tools/avr-gcc/*/bin/avr-size) avr-size)

.PHONY: all host avr test clean

all: host avr

host:
	mkdir -p build
	$(CC) $(CFLAGS) src/opcua_server.c platform/host_posix/main_posix.c -o $(HOST_BIN) $(LDFLAGS)

avr:
	arduino-cli compile --fqbn arduino:avr:mega \
		--libraries "$(CURDIR)" \
		--output-dir build/avr \
		platform/arduino_mega
	$(AVR_SIZE) --mcu=atmega2560 -C build/avr/arduino_mega.ino.elf

test: host
	pytest -v tests/

clean:
	rm -rf build