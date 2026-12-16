SOURCES := $(wildcard src/*.c)
HEADERS := $(wildcard src/*.h)

cryptid: $(SOURCES) $(HEADERS)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $(SOURCES) $(LDLIBS)

.PHONY: run clean
run: cryptid
	./cryptid

clean:
	$(RM) cryptid
