BREW           ?= brew
OPENSSL_PREFIX ?= $(shell $(BREW) --prefix openssl@4 2>/dev/null)
OPENSSL        := $(OPENSSL_PREFIX)/bin/openssl

CC     ?= cc
CFLAGS ?= -O2 -Wall -Wextra

KEYMASH ?= asdfjkl;asdghjkl

.PHONY: all deps check-deps keys demo clean

all: chomp unchomp

deps:
	$(BREW) list openssl@4 >/dev/null 2>&1 || $(BREW) install openssl@4

check-deps:
	@test -n "$(OPENSSL_PREFIX)" && test -x "$(OPENSSL)" || \
		{ echo "openssl@4 not found. Run: make deps"; exit 1; }

chomp: chomp.c | check-deps
	$(CC) $(CFLAGS) -I"$(OPENSSL_PREFIX)/include" $< -o $@ \
		-L"$(OPENSSL_PREFIX)/lib" -Wl,-rpath,"$(OPENSSL_PREFIX)/lib" -lcrypto

unchomp: unchomp.c | check-deps
	$(CC) $(CFLAGS) -I"$(OPENSSL_PREFIX)/include" $< -o $@ \
		-L"$(OPENSSL_PREFIX)/lib" -Wl,-rpath,"$(OPENSSL_PREFIX)/lib" -lcrypto

# Existing keys are never overwritten.
keys: mlkem-public.pem

mlkem-private.pem: | check-deps
	umask 077 && "$(OPENSSL)" genpkey -algorithm ML-KEM-768 -out $@

mlkem-public.pem: | mlkem-private.pem
	"$(OPENSSL)" pkey -in mlkem-private.pem -pubout -out $@

demo: chomp keys
	./chomp mlkem-public.pem '$(KEYMASH)'

# Removes the binaries only. Your keys are safe.
clean:
	rm -f chomp unchomp
