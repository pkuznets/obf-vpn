CC      = cc
CFLAGS  = -Wall -Wextra -O2 -std=c11

UNAME := $(shell uname)
ifeq ($(UNAME), Linux)
    CFLAGS += -D_POSIX_C_SOURCE=200809L
endif
TARGET  = obfvpn

SRCS    = src/main.c \
          src/log.c \
          src/profile.c \
          src/tun.c \
          src/shaper.c \
          src/setup.c \
          src/handshake.c \
          src/obf_ctrl.c \
          src/tunnel.c

OBJS    = $(SRCS:.c=.o)

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) $(TARGET)
