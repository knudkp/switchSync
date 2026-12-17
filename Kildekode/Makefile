CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra

ifeq ($(OS),Windows_NT)
  LDLIBS = -lws2_32 -liphlpapi
  TARGET = switchSync.exe
  RES = switchSync_res.o
else
  UNAME := $(shell uname -s)
  ifeq ($(UNAME),Darwin)
    LDLIBS =
  else
    LDLIBS = -lpthread
  endif
  TARGET = switchSync
  RES =
endif

all: $(TARGET)

$(TARGET): switchSync.c $(RES)
	$(CC) $(CFLAGS) -o $@ switchSync.c $(RES) $(LDLIBS)

switchSync_res.o: switchSync.rc switchSync.ico
	windres $< -O coff -o $@

# Krydskompilér Windows-exe (med ikon) fra Linux (kræver mingw-w64)
win: switchSync.c switchSync.rc switchSync.ico
	x86_64-w64-mingw32-windres switchSync.rc -O coff -o switchSync_res.o
	x86_64-w64-mingw32-gcc $(CFLAGS) -static -s -o switchSync.exe switchSync.c switchSync_res.o -lws2_32 -liphlpapi

clean:
	rm -f switchSync switchSync.exe switchSync_res.o

.PHONY: all win clean
