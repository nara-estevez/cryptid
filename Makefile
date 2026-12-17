SOURCES := $(wildcard src/*.c)
HEADERS := $(wildcard src/*.h)

cryptid: $(SOURCES) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(SOURCES) $(LDLIBS)

.PHONY: clean

clean:
	$(RM) cryptid
