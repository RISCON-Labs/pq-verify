CC ?= clang
CFLAGS ?= -std=c11 -O3 -Wall -Wextra -Werror

SRCS = hash.c ml_kem.c ml_dsa.c slh_dsa.c pq_verify_cli.c

all: build/pq_verify_c11

build/pq_verify_c11: $(SRCS) hash.h ml_kem.h ml_dsa.h slh_dsa.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(SRCS) -lm -o build/pq_verify_c11

clean:
	rm -rf build
