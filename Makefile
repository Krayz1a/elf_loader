CC=gcc
CFLAGS=-Wall -Wextra -O2
OBJS=main.o loader.o reloc.o

loader: $(OBJS)
	$(CC) $(CFLAGS) -o loader $(OBJS) -ldl

main.o: main.c loader.h
loader.o: loader.c loader.h
reloc.o: reloc.c loader.h

clean:
	rm -f $(OBJS) loader
