CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror -fPIC -fstack-protector-strong
LDFLAGS ?= -Wl,-z,relro,-z,now
all: libnss_dgp.so.2 pam_dgp.so
libnss_dgp.so.2: nss_dgp.c protocol.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -shared -Wl,-soname,libnss_dgp.so.2 -o $@ $< -ljson-c
pam_dgp.so: pam_dgp.c protocol.h
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -shared -o $@ $< -ljson-c -lpam
clean:
	rm -f libnss_dgp.so.2 pam_dgp.so
.PHONY: all clean
