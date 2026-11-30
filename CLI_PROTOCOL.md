# pq-verify Line-Oriented Batch & CLI Protocol

Both independent clean-room implementations (`c11/build/pq_verify_c11` and `go/pq_verify_go`) implement all cryptographic math from scratch (FIPS 202, FIPS 180-4, FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA) with **zero external cryptographic library dependencies** (and in Go, without importing `crypto/mlkem` or third-party PQC packages).

## Encoding Rules
- Binary inputs and outputs are lowercase hexadecimal strings.
- Empty byte strings (`len == 0`) are represented as `-`.
- Commands are read line-by-line from `stdin` when invoked as `<bin> batch`, producing exactly one response line on `stdout` per input line.

## Batch Commands
1. `KEM_KEYGEN <param> <d_hex> <z_hex>`
   - `<param>`: `ML-KEM-512` | `ML-KEM-768` | `ML-KEM-1024`
   - Output: `OK <ek_hex> <dk_hex>` or `ERR`
2. `KEM_EK_CHECK <param> <ek_hex>`
   - FIPS 203 Sec 7.2 modulus/length check on encapsulation key.
   - Output: `PASS` or `FAIL`
3. `KEM_DK_CHECK <param> <dk_hex>`
   - FIPS 203 Sec 7.3 hash/length check on decapsulation key (`H(ek)` match).
   - Output: `PASS` or `FAIL`
4. `KEM_ENCAP <param> <ek_hex> <m_hex>`
   - Runs `KEM_EK_CHECK` + `ML-KEM.Encaps_internal(ek, m)`.
   - Output: `OK <c_hex> <k_hex>` or `ERR`
5. `KEM_DECAP <param> <dk_hex> <c_hex>`
   - Runs `KEM_DK_CHECK`, ciphertext length check, and constant-time `ML-KEM.Decaps_internal(dk, c)` with implicit rejection.
   - Output: `OK <k_hex>` or `ERR`
6. `DSA_KEYGEN <param> <xi_hex>`
   - `<param>`: `ML-DSA-44` | `ML-DSA-65` | `ML-DSA-87`
   - Output: `OK <pk_hex> <sk_hex>` or `ERR`
7. `DSA_SIGN <param> <mode> <hash_alg> <sk_hex> <msg_or_mu_hex> <ctx_hex> <rnd_hex>`
   - `<mode>`: `internal` | `internal_mu` | `pure` | `prehash`
   - `<hash_alg>`: `none` or ACVP hash name (`SHA2-224`, `SHA2-256`, `SHA2-384`, `SHA2-512`, `SHA2-512/224`, `SHA2-512/256`, `SHA3-224`, `SHA3-256`, `SHA3-384`, `SHA3-512`, `SHAKE-128`, `SHAKE-256`)
   - `<rnd_hex>`: 32-byte hex (`-` means 32 zero bytes for deterministic signing)
   - Output: `OK <sig_hex>` or `ERR`
8. `DSA_VERIFY <param> <mode> <hash_alg> <pk_hex> <msg_or_mu_hex> <ctx_hex> <sig_hex>`
   - Output: `PASS` or `FAIL`
9. `SLH_KEYGEN <param> <sk_seed_hex> <sk_prf_hex> <pk_seed_hex>`
   - `<param>`: all 12 FIPS 205 sets (`SLH-DSA-{SHA2,SHAKE}-{128,192,256}{s,f}`)
   - Output: `OK <pk_hex> <sk_hex>` or `ERR`
10. `SLH_SIGN <param> <mode> <hash_alg> <sk_hex> <msg_hex> <ctx_hex> <addrnd_hex>`
    - `<mode>`: `internal` | `pure` | `prehash`
    - `<addrnd_hex>`: `-` for deterministic (`opt_rand = pk.seed`), or `n`-byte hex randomness
    - Output: `OK <sig_hex>` or `ERR`
11. `SLH_VERIFY <param> <mode> <hash_alg> <pk_hex> <msg_hex> <ctx_hex> <sig_hex>`
    - Output: `PASS` or `FAIL`
