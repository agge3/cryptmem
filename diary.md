After my first implementation of setting up my entries in a linked list, for
some reason I was expecting my driver to work differently; I was expecting my
application to be able to just read off the entire driver buffer and display it
statically. However, I soon came to the realization that without a llseek, my
application wouldn't know what to display and what not to display. For example,
my application is continuously querying my driver for the string buffer and
displaying it. However, this causes it to immediately jump to the end and run
out of display. What needs to happen is my application displays the entire
driver buffer, then llseeks back to the beginning on each display loop - this is
how we'll consistently display the buffer.

## Global vs. Instanced Entry List
I had to decide if I wanted my entry list to be global to the device driver (all
clients can access the same entry list), or instanced to the open file handle
(each client has a different entry list, facilitated by their open file handle).
### Global
#### Pros
 * The device driver is more versitile by allowing multiple clients to multiplex
   the same buffer
#### Cons
 * Introduces more complexity with the TTL expiry, because multiple clients
   being able to access the same buffer introduces the possibility that their
   expectations get ursurped from underneath their feet by another client.
 * Defeats the purpose of the cryptographic buffer, because a third-party client
   could inspect the buffer. If a client is expecting complete cryptographic
   ownership of its message store, this is a security vector where a third-party
   could break that security contract.
### Instanced
#### Pros
 * Each client gets its own entry list from the open file handle, so no
   third-party can inspect their entry list. This aligns with the purpose of the
   device driver: to provide an encrypted memory buffer store for clients to
   write to. By having their own list, their memory has no possible inspection
   from another client.
 * Simplifies the implementation somewhat, because we only have to worry about
   the cursor for each client into their list vs. invalidating other client's
   position.
#### Cons
 * Other clients cannot multiplex the buffer, so it loses some utility to server
   multiple clients concurrently (it still can, but with their own encrypted
   store)
### Solution
I chose to have each open command maintain an instance of its own list. This
allows cursor tracking to be easier and more intuitive to that list (we only have one state to
manage). Most importantly though, it serves the purpose of a cryptographic
memory store PER client, which is the ideal usage of the device driver.  
  
The purpose of the cryptmem device driver is to have an encrypted memory store
with a TTL expiry (or exceeding memory usage eviction), for clients to use to
have that facility on the operating system.  
  
## llseek
Handing seek is very tricky with the TTL. A clear issue arises: We may have our
current seek cursor, we evict entries with expiry that exceed the TTL, and then
our current seek cursor is out of sync with the state of the list (because
entries were deleted underneath it). Clearing the list is easy, because we just
set our seek cursor to beginning again.  
  
Having our seek cursor invalidated is a fundamental problem: We could evict the
entry our cursor is currently on and invalidate it, or we could evict entries
that came before it and invalidate it. There's a lot of shuffling around that
could happen, and we need to be sure to adjust our cursor in the case of an
eviction. In the case we evict the entry our cursor is already on, we also have
a major consistency problem: Do we set our cursor to previous or to next? What
decision best reflects the state of the cursor the client expects? Or do we
avoid that inconsistency altogether and set the cursor to an invalid state? If
the entry is expired, then the cursor is invalidated. This forces a lot of the
validation logic onto our client's and is not clean from a client perspective,
but providing next or previous is also not clean from a client perspective -
we're changing the data under their feet. We could also reset from the
beginning, but that makes implicit assumptions that we don't want our client's
to have to deal with. It's much simpler to simply invalidate the seek position
and return an error to the client. They know the TTL, so they should also be
able to reason about the logic that a message has exceeded the TTL.  
 
### Solution
 * In our eviction routine, if the entries that are evicted come BEFORE the seek
   cursor, then we decrement our seek cursor to deal with the shift. This keeps the
   client pointing at the same entry they were on.
 * If the entry that's evicted IS the seek cursor, then we set the cursor to an
   invalid state and the client is responsible for checking that.
    * We could also reset to 0, but that might be a false positive success to
      the client that causes bugs later down the road and masks what happen.
 * If the entry to be evicted comes AFTER the cursor, then we do nothing because
   the state of the cursor is unchanged.

```C
// adjust count to be in number of entries - we only read in entries.
// Everything in count after our entry offset is not read in this read
// request; the client is responsible for providing a count that correlates
// to number of entries.
int entries = count / sizeof(struct cryptmem_entry);
```

## Decryption Errors
I had an error where my decryption algorithm was failing, but only on the first
32 bytes. This error took a TON of tracking down systematically to find its
root cause. The following is a dump of CryptChat's server state (this was the
display name of clients displayed to CryptChat's client application too):
```
[DEBUG] server.c:150: broadcast: msg->client=ܑ����υtFe,C��
[DEBUG] server.c:150: broadcast: msg->client=ܑ����υtFe,C��
[DEBUG] server.c:150: broadcast: msg->client=ܑ����υtFe,C��
[DEBUG] server.c:150: broadcast: msg->client=ܑ����υtFe,C��
[DEBUG] server.c:150: broadcast: msg->client=%�����v���O;D��
[DEBUG] server.c:150: broadcast: msg->client=%�����v���O;D��
[DEBUG] server.c:150: broadcast: msg->client=�
V�}Tf�d���
[DEBUG] server.c:150: broadcast: msg->client=�
V�}Tf�d���
[DEBUG] server.c:150: broadcast: msg->client=ܑ����υtFe,C��
[DEBUG] server.c:150: broadcast: msg->client=ܑ����υtFe,C��
[DEBUG] server.c:150: broadcast: msg->client=ܑ����υtFe,C��
[DEBUG] server.c:150: broadcast: msg->client=ܑ����υtFe,C��
[DEBUG] server.c:150: broadcast: msg->client=%�����v���O;D��
[DEBUG] server.c:150: broadcast: msg->client=%�����v���O;D��
[DEBUG] server.c:150: broadcast: msg->client=�
V�}Tf�d���
[DEBUG] server.c:150: broadcast: msg->client=�
V�}Tf�d���
[DEBUG] server.c:150: broadcast: msg->client=ܑ����υtFe,C��
[DEBUG] server.c:150: broadcast: msg->client=ܑ����υtFe,C��
[DEBUG] server.c:150: broadcast: msg->client=ܑ����υtFe,C��
[DEBUG] server.c:150: broadcast: msg->client=ܑ����υtFe,C��
```
As we can see, we have a garbled client name. Furthermore, if we dump the memory
at the `msg_t` pointer, we see the following:
```
[DEBUG] server.c:135: retrieve: msg DUMP:
0000: 80 d0 94 c9 84 b4 4e b4  23 91 3d fa e7 98 39 4e 
0010: 00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00 
0020: 65 65 65 65 65 65 65 65  65 65 65 65 65 65 65 65 
0030: 65 65 65 65 65 65 65 65  65 65 65 65 65 65 65 65 
0040: 65 65 65 65 65 65 65 65  65 65 65 65 65 65 65 65 
0050: 65 65 65 65 65 65 65 65  65 65 65 65 65 65 65 65 
0060: 65 65 65 65 65 65 65 65  65 65 65 65 65 65 65 65 
0070: 65 65 65 65 65 65 65 65  65 65 65 65 65 65 65 65 
0080: 65 65 65 65 65 65 65 65  65 65 65 65 65 65 65 65 
0090: 65 65 65 65 65 65 65 65  65 65 65 65 65 65 65 65 
00a0: 65 65 65 65 65 65 65 65  65 65 65 65 65 65 65 65 
00b0: 65 65 65 65 65 65 65 65  65 65 65 65 65 65 65 65 
00c0: 65 65 65 65 65 65 65 65  65 65 65 65 65 65 65 65 
00d0: 65 65 65 65 65 65 65 65  65 65 65 65 65 65 65 65 
00e0: 65 65 65 65 65 65 65 65  00 00 00 00 00 00 00 00 
```
So, again, a garbled display name.  
  
We moved to debugging on the /dev/cryptmem side, to see the following dumps from
the encryption process (truncated):
```
[12831.592648] cryptmem [DEBUG]:
/home/agge-ubuntu/school/dd/Module/cryptmem.c:398:
cryptmem_encrypt: Entered

[12831.592668] cryptmem [DEBUG]:
/home/agge-ubuntu/school/dd/Module/cryptmem.c:417:
cryptmem_encrypt: src DUMP:
[12831.592978] 53 65 72 76 65 72 00 00
00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00

[12831.592998] cryptmem [DEBUG]:
/home/agge-ubuntu/school/dd/Module/cryptmem.c:418:
cryptmem_encrypt: dst DUMP: 
[12831.593405] b1 e4 99 bb be f2 e0 ea
3b c5 7f cb 1b 8d 56 e7
9e d2 58 49 6c b9 dc 1b
ed b0 bf 1e 54 32 f3 66

[12831.593426] cryptmem [DEBUG]:
/home/agge-ubuntu/school/dd/Module/cryptmem.c:420:
cryptmem_encrypt: Exited

[12831.593432] cryptmem [DEBUG]:
/home/agge-ubuntu/school/dd/Module/cryptmem.c:646:
cryptmem_write: Exited

[13045.929836] cryptmem [DEBUG]:
/home/agge-ubuntu/school/dd/Module/cryptmem.c:429:
cryptmem_decrypt: Entered

[13045.929844] cryptmem [DEBUG]:
/home/agge-ubuntu/school/dd/Module/cryptmem.c:447:
cryptmem_decrypt: src DUMP: 
[13045.930062] b1 e4 99 bb be f2 e0 ea
3b c5 7f cb 1b 8d 56 e7
9e d2 58 49 6c b9 dc 1b
ed b0 bf 1e 54 32 f3 66

[13045.930073] cryptmem [DEBUG]:
/home/agge-ubuntu/school/dd/Module/cryptmem.c:448:
cryptmem_decrypt: dst DUMP: 
[13045.930227] df 0a 70 68 dd c6 0e 91
47 61 bc 25 bb 74 7c c2
00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00

[13045.930237] cryptmem [DEBUG]: 
/home/agge-ubuntu/school/dd/Module/cryptmem.c:450:
cryptmem_decrypt: Exited
```
After debugging this to the exact instance it was happening (after encrypt), we
only had a couple variables to inspect:
 * The buffer: We already inspected.
 * The scatterlist: We carefully reviewed the Linux kernel API documentation to
   ensure our src and dst were correct for the encryption/decryption.
 * The PKCS #7 padding: We carefully reviewed our implementation of this was to
   specification.
 * The initialization vector (IV): We move to inspect that.

When dumping the initialization vector, we find something interesting:
```
[15183.669400] cryptmem [DEBUG]:
/home/agge-ubuntu/school/dd/Module/cryptmem.c:622:
cryptmem_write: entry->iv DUMP: 
[15183.669412] 36 ab fd 59 fa 0a e7 01 06 ef 48 d3 98 3e 91 f6 

[15184.202582] cryptmem [DEBUG]:
/home/agge-ubuntu/school/dd/Module/cryptmem.c:750:
cryptmem_read: entry->iv DUMP: 
[15184.202594] e8 0e 57 6b d5 7e f5 9e 05 03 ad 9d a8 89 f4 e8 
```
Those are different bytes! We move further to inspect that the pointers are the
same...
    
NOTE: We also changed our vmalloc to kmalloc to alleviate any complexity from
paging with the cryptographic routine.  

When we inspect the pointer's we see the following:

```
[16079.179816] cryptmem [DEBUG]:
/home/agge-ubuntu/school/dd/Module/cryptmem.c:623:
cryptmem_write: entry=000000000cfc26d1, entry->iv=00000000844c950c

[16079.881360] cryptmem [DEBUG]:
/home/agge-ubuntu/school/dd/Module/cryptmem.c:752:
cryptmem_read: entry=000000000cfc26d1, entry->iv=00000000844c950c
```
So, the pointers are the same... That means that the encryption algorithm was
changing the data at the IV memory; we instead make a copy of the IV data on the
stack and pass that so our original IV bytes are protected from mutation.  
  
This bug took a LONG time to trace down. I was very sure it was not the IV,
because no-where in the kernel's cryptography API documentation for
`skcipher_request_set_crypt` did it say that the data at the pointer would be
mutated. It only said to supply the IV, and since the IV for
encryption/decryption cannot change to successfully decrypt, one would imagine
that the IV supplied to that function is safe from mutation; OR, if it wasn't it
would be documented as such. No where was this stated in the documentation
though, and I extensively reviewed it. Regardless, we now know that the data at
the pointer can be manipulated and we should be extremely careful passing
non-mutable data's direct address to a function call, even if the documentation
doesn't warn us.

## lst_count
With kernel debug, noticed that the list count wasn't being incremented properly.
I thought I incremented it properly it write, but I must have got focused on other 
things and forgot. Add list increment properly when we write.
It was incremented properly but in the mutex, that's why I missed it!

## Prompt Scrolling Down as Messages Are Received
In CryptChat, I have a poll/send/recv loop on the server's socket where (1) the
server sends the cryptmem's buffer to each client and (2) the client's send any
stdin to the server. What was happening in practice was that the server was
depositing its message bank into cryptchat, and then for each message sending
the message to the client. On the client, in it's loop, it's polling and
checking stdin and the server' socket each loop iteration. As the server is
beginning from llseek 0 of cryptchat and then iterating down, each poll on the
client was receiving one message at a time. So the end effect was that the
client had an endless scroll of messages redisplaying inbetween it's own stdin
fd poll. This was unpleasant to interact with because the same messages kept
scrolling down, and also input kept being broken by messages.  
  
This problem was in fact intended behavior. I wanted the server to read the
whole state of cryptmem (the cryptographic volatile store) and use that as the
source of truth. cryptmem was the store, and the server simply displays the
store and doesn't store anything itself. However, I needed to design it in a way
that was pleasant to the user (instead of this endless broken-feeling stdout
prompt). Initially I thought the solution was manipulate the stdout stream, but
I instead opted for using ncurses as a terminal UI library. I felt that this
would better control the stdout because I could bind it to a window context.
Even with ncurses though, the problem of refreshing the window still
fundamentally remains.  
  
Initially I thought of buffering the messages on the client, but I decided this
would defeat the purpose of the cryptographic store device driver. The real
problem is that poll cannot be switching contexts between stdin and the sockfd.
Instead of the server iterating through the messages in the cryptographic store,
it would accumulate them into a flattened payload (one string), and send the
payload header to inform the client of the message bank. So on each poll, if the
client gets a recv signal from the server, it parses for the payload identifier.
From there, it knows the size of the rest of payload and instantiates a buffer
with that size to receive it. It then sends the entire payload (minus the
header) to a helper function for ncurses. ncurses truncates the oldest lines
(this is already complex enough for this assignment, we don't need to implement
scroll), and displays as many lines as it can in its current window display -
from newest at the bottom to oldest at the top. 
  
On the server end, instead of broadcasting each individual message that it has
parsed from cryptmem's entries, it simply reads the entire cryptmem buffer,
flattens all the messages into one string with known boundaries, and then
prepends a known payload identifier with a size that the client can accept.  
  
This accomplishes the objective that the cryptmem device driver is a
cryptographic volatile memory store with a TTL. The server simply reads whatever
state is in cryptmem and then delivers the payload to the client. The client
reads the payload and then does some UI post-processing to display the buffer.
This all happens in one recv by the client, so the poll alternation between
stdin and sockfd doesn't breakup the client's behavior.  
  
Additionally, uses ncurses we can keep a separate chat and input window, so the
redraw on the chat and the redraw on the input aren't conflicting with
eachother.  

## Payload Size
There was a mismatch in expected payload size to actual payload size when
sending the message payload from the server to the client:
```[DEBUG] server.c:155: broadcast: size=2080
[DEBUG] server.c:217: reader: client_msgs (HEADER)=CRYPTCHAT_PAYLOAD_SIZE:1040
[DEBUG] server.c:220: reader: msg[0].client=Server, msg[0].buf=hello has joined the chat
[DEBUG] server.c:232: reader: client_msgs (PAYLOAD)=[06:11:26] Server: hello has joined the cha

D_SIZE:1040
           [DEBUG] client.c:322: main: bytes=992, sizeof(msgs)=1040
                                                                   Bad server payload 
```
If we look at our code, we see the exact mismatch...!
```C
// server.c
#define MAX_CLIENTS 10
#define MAX_MSG_SIZE (DEFAULT_ENTRY_SIZE - 32 - sizeof(size_t) - sizeof(time_t))
#define SOCK_PATH "/tmp/cryptchat.sock"
#define MAX_MSG_COUNT 100
#define FMT_SIZE 64

// client.c
#define MAX_MSG_SIZE 1024
#define FMT_SIZE 64
```
Since we're mocking, we're playing loose with our project organization to see a
proof of concept. If we look at the above headers, there's a size mismatch with
how we're sending and receiving the messages. Furthermore, if we do the math on the
offsets we see our bytes match exactly from recv with these numbers corrected - that's great news!
We'll move torwards centralizing our globals in a client header file that the server provides.
That way our client will get the exact globals the server API provides
(similar to what we did with cryptmem API globals for the server).
This will also clean up our project organization and give us a stable API.

## Testing CryptChat
After getting the mock working with cryptmem and CryptChat, I decided that
testing each component of my work was troublesome when combined together. I'm
fighting bugs from cryptmem and CryptChat in both directions. cryptmem was
soundly working for the CryptChat use-case, so I needed to focus on the UX of
CryptChat (this need largely came from implementing ncurses for CryptChat's
client - my input bar with cursor wasn't sending its buffer to the server, and
subsequently the device driver). I decided to separate the two instances for
easier testing. The way I could testing the functionality of cryptmem in a
simplified form, and test the functionality of CryptChat without the complexity
overhead of cryptmem. In my CryptChat, I defined a TEST macro; instead of
CryptChat opening cryptmem, it would open a dummy file for I/O in /tmp. It would
reset this file on each run, and assign it as the `cryptmem_fd` in my code. This
required little change and enabled a TEST switch for me to use to focus on my
client application and device driver separately.  
  
Additionally, cryptmem could be mocked in a simple rundown of all its functions
in a controlled environment, to ensure granular functionality of the device
driver before integration into CryptChat, and vice versa.  
  
## Limitations
 * ncurses has absolutely no safeguards and is just a mock GUI that requires
   careful handling. If the user doesn't resize the window, or scroll it works
   great. However, there's no handling in the code for those operations (there
   will be), so they're not handled correctly. DON'T scroll or resize the
   window. Of course, in a revised implementation those will be handled
   correctly; ncurses is purely in a proof-of-concept and
   a functional demo stage.
 * Signal handling on the server and clients isn't handled correctly. If the
   server is the first to handle an exit signal, then all the client's will
   properly disconnect. If the client itself sends an exit signal and then
   exits, the server is in a limbo state where it doesn't respond to signals and
   has to be `kill -9` to exit. This is either a problem with the handling of
   when a client disconnects or the signal handling itself. The signal handling
   is in a naive state - implemented, but not robust.
 * The entirey of cryptchat is in a proof-of-concept and demo state. There's
   error handling on every operation (i.e., returns are checked), but there's
   not an overlying graceful shutdown that's performed. This will be a future
   implementation with more thorough testing.
