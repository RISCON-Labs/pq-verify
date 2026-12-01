CC ?= clang
CFLAGS ?= -std=c11 -O3 -Wall -Wextra -Werror
ASAN_CFLAGS ?= -std=c11 -O1 -g -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer
CBMC ?= cbmc
CBMC_FLAGS ?= --bounds-check --pointer-check --pointer-overflow-check --signed-overflow-check --div-by-zero-check --undefined-shift-check --unwinding-assertions
CBMC_HINTS_UNWIND = --slice-formula --unwindset decode_hints.0:5,decode_hints.1:5,decode_hints.2:5,fill_nondet.0:9,main.0:5,main.1:5,main.2:5,prove_param_table_layout.0:4

SRCS = hash.c ml_kem.c ml_dsa.c slh_dsa.c pq_verify_cli.c
HDRS = hash.h ml_kem.h ml_dsa.h slh_dsa.h

.PHONY: all asan cbmc cbmc-negative clean

all: build/pq_verify_c11

build/pq_verify_c11: $(SRCS) $(HDRS)
	@mkdir -p build
	$(CC) $(CFLAGS) $(SRCS) -lm -o build/pq_verify_c11

asan: build/pq_verify_c11_asan

build/pq_verify_c11_asan: $(SRCS) $(HDRS)
	@mkdir -p build
	$(CC) $(ASAN_CFLAGS) $(SRCS) -lm -o build/pq_verify_c11_asan

cbmc:
	$(CBMC) $(CBMC_FLAGS) --unwind 34 cbmc/proof_ct_primitives.c
	$(CBMC) $(CBMC_FLAGS) --unwind 10 cbmc/proof_ml_kem_arith.c
	$(CBMC) $(CBMC_FLAGS) --unwind 10 cbmc/proof_ml_dsa_arith.c
	$(CBMC) $(CBMC_FLAGS) $(CBMC_HINTS_UNWIND) cbmc/proof_ml_dsa_sig_decode.c

cbmc-negative:
	@set -e; \
	check_neg() { \
		name="$$1"; shift; \
		set +e; "$$@" >/dev/null 2>&1; rc=$$?; set -e; \
		if [ "$$rc" -ne 10 ]; then \
			echo "FAIL: negative control $$name exited $$rc (expected 10)" >&2; \
			exit 1; \
		fi; \
		echo "PASS: negative control $$name caught by CBMC (exit 10)"; \
	}; \
	check_neg ct_memeq $(CBMC) $(CBMC_FLAGS) --unwind 34 -DFAULT_INJECT_CT_MEMEQ cbmc/proof_ct_primitives.c; \
	check_neg barrett_ceiling $(CBMC) $(CBMC_FLAGS) --unwind 10 -DFAULT_INJECT_BARRETT cbmc/proof_ml_kem_arith.c; \
	check_neg decompose_wrap $(CBMC) $(CBMC_FLAGS) --unwind 10 -DFAULT_INJECT_DECOMPOSE cbmc/proof_ml_dsa_arith.c; \
	check_neg hints_oob $(CBMC) $(CBMC_FLAGS) $(CBMC_HINTS_UNWIND) -DFAULT_INJECT_HINTS cbmc/proof_ml_dsa_sig_decode.c

clean:
	rm -rf build
