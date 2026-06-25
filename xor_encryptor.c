#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HMAC_SIZE 32   /* SHA-256 produces 32 bytes */
#define BUF_SIZE 65536 /* 64KB read/write buffer   */

/*
 * XOR encrypt/decrypt a buffer in-place using a repeating key.
 * `offset` is the current position in the stream (for key alignment).
 */
static void xor_buf(unsigned char *buf, size_t len, const char *key,
                    size_t key_len, size_t offset) {
  for (size_t i = 0; i < len; i++) {
    buf[i] ^= key[(offset + i) % key_len];
  }
}

/*
 * Compute HMAC-SHA256 over an entire file starting from `start_offset`.
 * Uses the OpenSSL 3.0+ EVP_MAC API.
 * Leaves the file position unchanged on return.
 */
static int compute_file_hmac(FILE *f, long start_offset, const char *key,
                             size_t key_len, unsigned char *out_hmac) {
  unsigned char buf[BUF_SIZE];
  int ret = -1;

  EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
  if (!mac)
    return -1;

  EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
  if (!ctx) {
    EVP_MAC_free(mac);
    return -1;
  }

  /* Set digest to SHA-256 */
  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA256", 0),
      OSSL_PARAM_construct_end()};

  if (!EVP_MAC_init(ctx, (const unsigned char *)key, key_len, params))
    goto cleanup;

  long saved_pos = ftell(f);
  fseek(f, start_offset, SEEK_SET);

  size_t n;
  while ((n = fread(buf, 1, BUF_SIZE, f)) > 0) {
    if (!EVP_MAC_update(ctx, buf, n)) {
      fseek(f, saved_pos, SEEK_SET);
      goto cleanup;
    }
  }

  size_t hmac_len = 0;
  if (!EVP_MAC_final(ctx, out_hmac, &hmac_len, HMAC_SIZE)) {
    fseek(f, saved_pos, SEEK_SET);
    goto cleanup;
  }

  fseek(f, saved_pos, SEEK_SET);
  ret = 0;

cleanup:
  EVP_MAC_CTX_free(ctx);
  EVP_MAC_free(mac);
  return ret;
}

/*
 * Encrypt: XOR the file, then prepend HMAC-SHA256 of the ciphertext.
 *
 * Output format:  [32-byte HMAC] [XOR-encrypted data]
 */
static int encrypt_file(const char *input_file, const char *output_file,
                        const char *key) {
  size_t key_len = strlen(key);
  unsigned char buf[BUF_SIZE];

  FILE *infile = fopen(input_file, "rb");
  if (!infile) {

    perror("ERROR opening input file");
    return EXIT_FAILURE;
  }

  FILE *outfile = fopen(output_file, "wb");
  if (!outfile) {
    perror("ERROR opening output file");
    fclose(infile);
    return EXIT_FAILURE;
  }

  /* Reserve space for the HMAC (will be written later) */
  unsigned char placeholder[HMAC_SIZE] = {0};
  fwrite(placeholder, 1, HMAC_SIZE, outfile);

  /* XOR encrypt and write ciphertext */
  size_t offset = 0;
  size_t n;
  while ((n = fread(buf, 1, BUF_SIZE, infile)) > 0) {
    xor_buf(buf, n, key, key_len, offset);
    fwrite(buf, 1, n, outfile);
    offset += n;
  }

  fclose(infile);
  fclose(outfile);

  /* Reopen as read+write to compute HMAC over written ciphertext */
  outfile = fopen(output_file, "rb+");
  if (!outfile) {
    perror("ERROR reopening output file for HMAC");
    return EXIT_FAILURE;
  }

  /* Compute HMAC over the ciphertext (skip the HMAC placeholder) */
  unsigned char hmac[HMAC_SIZE];
  if (compute_file_hmac(outfile, HMAC_SIZE, key, key_len, hmac) != 0) {
    fprintf(stderr, "ERROR computing HMAC\n");
    fclose(outfile);
    return EXIT_FAILURE;
  }

  /* Write the real HMAC at the start of the file */
  fseek(outfile, 0, SEEK_SET);
  fwrite(hmac, 1, HMAC_SIZE, outfile);

  fclose(outfile);
  printf("ENCRYPTED successfully\n");
  printf("Written to %s\n", output_file);
  return EXIT_SUCCESS;
}

/*
 * Decrypt: verify HMAC first, then XOR-decrypt the ciphertext.
 */
static int decrypt_file(const char *input_file, const char *output_file,
                        const char *key) {
  size_t key_len = strlen(key);
  unsigned char buf[BUF_SIZE];

  FILE *infile = fopen(input_file, "rb");
  if (!infile) {
    perror("ERROR opening input file");
    return EXIT_FAILURE;
  }

  /* Read the stored HMAC */
  unsigned char stored_hmac[HMAC_SIZE];
  if (fread(stored_hmac, 1, HMAC_SIZE, infile) != HMAC_SIZE) {
    fprintf(stderr, "ERROR: file too small or not encrypted\n");
    fclose(infile);
    return EXIT_FAILURE;
  }

  /* Compute HMAC over the ciphertext portion */
  unsigned char computed_hmac[HMAC_SIZE];
  if (compute_file_hmac(infile, HMAC_SIZE, key, key_len, computed_hmac) != 0) {
    fprintf(stderr, "ERROR computing HMAC\n");
    fclose(infile);
    return EXIT_FAILURE;
  }

  /* Verify — constant-time comparison to prevent timing attacks */
  if (CRYPTO_memcmp(stored_hmac, computed_hmac, HMAC_SIZE) != 0) {
    fprintf(stderr, "HMAC VERIFICATION FAILED!\n");
    fprintf(stderr, "File has been tampered with, or wrong key.\n");
    fclose(infile);
    return EXIT_FAILURE;
  }

  printf("HMAC verified OK\n");

  /* HMAC is good — now decrypt */
  FILE *outfile = fopen(output_file, "wb");
  if (!outfile) {
    perror("ERROR opening output file");
    fclose(infile);
    return EXIT_FAILURE;
  }

  fseek(infile, HMAC_SIZE, SEEK_SET);
  size_t offset = 0;
  size_t n;
  while ((n = fread(buf, 1, BUF_SIZE, infile)) > 0) {
    xor_buf(buf, n, key, key_len, offset);
    fwrite(buf, 1, n, outfile);
    offset += n;
  }

  fclose(infile);
  fclose(outfile);
  printf("DECRYPTED successfully\n");
  printf("Written to %s\n", output_file);
  return EXIT_SUCCESS;
}

static void usage(const char *prog) {
  fprintf(stderr, "Usage: %s -e|-d <input_file> <output_file> <key>\n", prog);
  fprintf(stderr, "  -e    Encrypt\n");
  fprintf(stderr, "  -d    Decrypt (verifies HMAC before decrypting)\n");
}

int main(int argc, char *argv[]) {
  if (argc != 5) {
    usage(argv[0]);
    return EXIT_FAILURE;
  }

  const char *mode = argv[1];
  const char *input_file = argv[2];
  const char *output_file = argv[3];
  const char *key = argv[4];

  if (strlen(key) == 0) {
    fprintf(stderr, "ERROR: key must not be empty\n");
    return EXIT_FAILURE;
  }

  if (strcmp(mode, "-e") == 0) {
    return encrypt_file(input_file, output_file, key);
  } else if (strcmp(mode, "-d") == 0) {
    return decrypt_file(input_file, output_file, key);
  } else {
    fprintf(stderr, "ERROR: first argument must be -e or -d\n");
    usage(argv[0]);
    return EXIT_FAILURE;
  }
}
