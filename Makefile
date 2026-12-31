CC      = gcc
CFLAGS  = -O2 -Wall -Wextra
TARGET  = portscan
SRC     = portscan.c

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $(TARGET) $(SRC)

clean:
	rm -f $(TARGET)
