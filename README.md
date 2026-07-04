# XOR Encryptor with HMAC-SHA256

## Overview

This project is a command-line file encryption utility written in C. It encrypts files using a repeating-key XOR cipher and protects the encrypted data with an HMAC-SHA256 authentication tag using OpenSSL.

The output file stores the HMAC followed by the encrypted data. During decryption, the HMAC is verified before any data is decrypted, ensuring that tampered or corrupted files are detected.

---

## Features

- XOR-based file encryption
- HMAC-SHA256 integrity verification
- Constant-time HMAC comparison using `CRYPTO_memcmp`
- Encrypt-then-MAC design
- Buffered file processing for large files
- Uses the OpenSSL 3.x EVP_MAC API

---

## File Format

Encrypted files are stored as:

```text
+----------------------+----------------------+
| 32-byte HMAC         | XOR Ciphertext       |
+----------------------+----------------------+
```

The HMAC is computed over the ciphertext only.

---

## Requirements

- GCC
- OpenSSL development libraries (OpenSSL 3.x or later)
- Make

### Fedora

```bash
sudo dnf install gcc make openssl-devel
```

### Ubuntu/Debian

```bash
sudo apt install build-essential libssl-dev
```

---

## Building

Compile the project:

```bash
make
```

This generates the executable:

```text
xor_encryptor
```

To remove the executable:

```bash
make clean
```

---

## Usage

### Encrypt a file

```bash
./xor_encryptor -e <input_file> <output_file> <key>
```

Example:

```bash
./xor_encryptor -e message.txt message.enc mysecretkey
```

### Decrypt a file

```bash
./xor_encryptor -d <input_file> <output_file> <key>
```

Example:

```bash
./xor_encryptor -d message.enc recovered.txt mysecretkey
```

If the HMAC verification fails, the program terminates without decrypting the file.

---

## How It Works

### Encryption

1. Read the input file.
2. Encrypt the contents using a repeating-key XOR cipher.
3. Write the ciphertext to the output file.
4. Compute an HMAC-SHA256 over the ciphertext.
5. Prepend the HMAC to the encrypted file.

### Decryption

1. Read the stored HMAC.
2. Compute a new HMAC over the ciphertext.
3. Compare the two HMAC values using `CRYPTO_memcmp`.
4. If they match, decrypt the ciphertext using XOR.
5. If they do not match, terminate without decrypting.

---

## Security Notes

This project demonstrates authenticated file encryption by combining XOR encryption with HMAC-SHA256.

The HMAC provides strong integrity protection by detecting any modifications to the encrypted file.

However, the repeating-key XOR cipher is **not cryptographically secure** and is intended for educational purposes only. For production applications, modern authenticated encryption algorithms such as **AES-GCM** or **ChaCha20-Poly1305** should be used.

---

## Build Configuration

```make
CC=gcc
CFLAGS=-Wall -Wextra -std=c11 -O2
LDFLAGS=-fuse-ld=bfd -lcrypto
TARGET=xor_encryptor
SRC=xor_encryptor.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRC) $(LDFLAGS)

clean:
	rm -f $(TARGET)
```

---

## License

This project is intended for educational and demonstration purposes.
