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

