ROOTNAME=
FOPTION=_client
FOPTION_SERVER=_server
RUNOPTIONS=
CC=gcc
CFLAGS= -g -I.
LIBS =-l pthread -lncurses -ltinfo
LIBS_SERVER =-l pthread
DEPS = 
OBJ = $(ROOTNAME)$(FOPTION).o
OBJ_SERVER = $(ROOTNAME)$(FOPTION_SERVER).o

all: $(ROOTNAME)$(FOPTION) $(ROOTNAME)$(FOPTION_SERVER)

%.o: %.c $(DEPS)
	$(CC) -c -o $@ $< $(CFLAGS) 

# build client
$(ROOTNAME)$(FOPTION): $(OBJ)
	$(CC) -o $@ $^ $(CFLAGS) $(LIBS)

# build server
$(ROOTNAME)$(FOPTION_SERVER): $(OBJ_SERVER)
	$(CC) -o $@ $^ $(CFLAGS) $(LIBS_SERVER)

clean:
	rm *.o $(ROOTNAME)$(FOPTION)
	rm *.o $(ROOTNAME)$(FOPTION_SERVER)

run: $(ROOTNAME)$(FOPTION)
	./$(ROOTNAME)$(FOPTION) $(RUNOPTIONS)

vrun: $(ROOTNAME)$(FOPTION)
	valgrind ./$(ROOTNAME)$(FOPTION) $(RUNOPTIONS)
