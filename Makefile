UNAME_S := $(shell uname -s)

PREFIX      ?= /usr/local
CC          ?= gcc
GZIP        ?= gzip
INSTALL     ?= install
ASCIIDOCTOR ?= asciidoctor
SBINDIR     ?= $(DESTDIR)$(PREFIX)/sbin
MANDIR      ?= $(DESTDIR)$(PREFIX)/share/man

ifdef DEBUG
CFLAGS  ?= -g -O0 -DDEBUG
else
CFLAGS  ?= -O2
endif

HARDEN_CFLAGS ?= -fPIE -fstack-protector-strong
ifndef DEBUG
ifeq ($(findstring -D_FORTIFY_SOURCE,$(CFLAGS) $(CPPFLAGS)),)
HARDEN_CPPFLAGS ?= -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
endif
endif
ifneq ($(UNAME_S),Darwin)
HARDEN_LDFLAGS ?= -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
endif

WARN_CFLAGS := -Wall -Wextra -Werror \
	-Wformat=2 -Wno-format-nonliteral -Werror=format-security -Wshadow \
	-Wno-missing-braces -Wno-missing-field-initializers -Wno-address-of-packed-member

ALL_CPPFLAGS := $(HARDEN_CPPFLAGS) $(CPPFLAGS)
ALL_CFLAGS   := -std=gnu99 $(CFLAGS) $(HARDEN_CFLAGS) -fno-strict-aliasing $(WARN_CFLAGS)
ALL_LDFLAGS  := $(HARDEN_LDFLAGS) $(LDFLAGS)

SRCS := $(wildcard src/*.c)
OBJS := $(SRCS:.c=.o)
DEPS := $(OBJS:.o=.d)

.PHONY: all install test clean

all: ndppd ndppd.8.gz ndppd.conf.5.gz

install: all
	$(INSTALL) -d $(SBINDIR) $(MANDIR)/man8 $(MANDIR)/man5
	$(INSTALL) -m 0755 ndppd $(SBINDIR)/ndppd
	$(INSTALL) -m 0644 ndppd.8.gz $(MANDIR)/man8/ndppd.8.gz
	$(INSTALL) -m 0644 ndppd.conf.5.gz $(MANDIR)/man5/ndppd.conf.5.gz

%.gz: %.adoc
	$(ASCIIDOCTOR) -b manpage $< -o - | $(GZIP) > $@

ndppd: $(OBJS)
	$(CC) $(OBJS) -o $@ $(ALL_LDFLAGS) $(LIBS)

%.o: %.c
	$(CC) $(ALL_CPPFLAGS) $(ALL_CFLAGS) -MMD -MP -c -o $@ $<

-include $(DEPS)

test:
	$(CC) -std=gnu99 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
		-fno-strict-aliasing -Wall -Wextra -Wformat=2 -Wno-format-nonliteral -Werror=format-security \
		-Wno-missing-braces -Wno-missing-field-initializers \
		-Isrc tests/test_security.c -o tests/test_security
	./tests/test_security

clean:
	rm -rf ndppd ndppd.conf.5.gz ndppd.8.gz tests/test_security tests/test_security.dSYM $(OBJS) $(DEPS)
