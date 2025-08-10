/**************************************************************
* GitHub-Name:: agge3
*
* File:: baxter_tyler_HW6_server.c
*
* Description:: CryptChat server that accepts client connections on
* the server's socket, stores client messages in /dev/cryptmem, and
* broadcasts the cryptographic store the connected clients.
*
**************************************************************/

#include "baxter_tyler_HW6_cryptchat.h"
#include "baxter_tyler_HW6_util.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define MAX_CLIENTS 10
#define MAX_MSG_COUNT 100

/**
 * @struct msg_t
 * Message structure to store a message and it's metadata (e.g., client name,
 * timestamp, etc.). This structure is flattened and encrypted in a single write
 * to cryptmem. We then extract the data back when we retreive based on this
 * memory layout.
 *
 * @note We use GCC's attribute to pack this so there's no space in the memory
 * layout for when we flatten and store in cryptmem. Alternatively, we could
 * make sure that we align to members in the struct to ensure this, but GCC's
 * attribute is a more consistent and scalable way of packing.
 *
 * @var client[CRYPTCHAT_CLIENT_SIZE]	The client's username.
 *
 * @var buf[MAX_MSG_SIZE]				The actual message content of the client
 * 										is stored in this buffer.
 *
 * @var size_t len						The length of the buffer.
 *
 * @var time_t timestamp				The timestamp of when the client sent
 * 										this message.
 */
typedef struct msg_t {
	char client[CRYPTCHAT_CLIENT_SIZE];
	char buf[MAX_MSG_SIZE];
	size_t len;
	time_t timestamp;
} __attribute__((packed)) msg_t;

/**
 * @struct client_t
 * Client structure for storing information about each client. This stores their
 * open file descriptor, their username, and whether their active or not.
 *
 * @var int fd								The client's open file descriptor.
 *
 * @var char name[CRYPTCHAT_CLIENT_SIZE]	The client's username.
 *
 * @var int active							Boolean flag on whether the client
 * 											is active or not (i.e., they're
 * 											connected or disconnected to the
 * 											server's socket.
 */
typedef struct client_t {
	int fd;
	char name[CRYPTCHAT_CLIENT_SIZE];
	int active;
} client_t;

/* Static global instance variables to this file: */
/**
 * @var int cryptmem_fd	cryptmem's open file descriptor for this server
 * instance. This is default initialized as -1; we expect a valid (positive)
 * file descriptor when we open the cryptmem device driver.
 */
static int cryptmem_fd = -1;

/*
 * @var client_t clients[MAX_CLIENTS]	The server's client connections. A
 * client is marked as active in their client_t structure on whether we should
 * receive and broadcast messages from them.
 */
static client_t clients[MAX_CLIENTS];

/**
 * @var int num_clients	The number of active clients.
 */
static int num_clients = 0;

/**
 * @pthread_mutex_t clients_mutex	The mutex for the client's array. Our
 * clients are listened to on separate threads, so the client's array is a
 * critical section we must lock when a client signals a modification.
 */
static pthread_mutex_t clients_mutex = PTHREAD_MUTEX_INITIALIZER;

/**
 * @var pthread_t	The thread we read messages from cryptmem on.
 */
static pthread_t msgth;

/**
 * @var int running	Our running state.
 *
 * @note Volatile so that compiler doesn't optimize away our explicit state
 * change.
 */
static volatile int running = 1;

/**
 * @var struct cryptmem key	We use cryptmem's key structure to store our
 * randomly-generated unique key for this server instance. This is global so
 * that we can re-access our key after we generate it.
 */
struct cryptmem_key key;

/**
 * Exit handler for CryptChat server. We forward exit signals from the OS to
 * this function via signal(2) to handle a clean exit.
 */
void exit_handler(int sig) { running = 0; }

/**
 * This function initializes our connection to the cryptmem device driver. We
 * set this server instance's TTL and cryptographic key for cryptmem through
 * ioctl in this function. Any errors it returns are fatal errors for the
 * server.
 */
int init_cryptmem(unsigned int ttl) {
	// open a file descriptor to the cryptmem device driver; we require read and
	// write. We use the DEV_PATH supplied by the cryptmem header file. After
	// opening our unique file descriptor, we have our own cryptographic store
	// that other user-space applications cannot peer into; this protects the
	// security of our server.
	cryptmem_fd = open(DEV_PATH, O_RDWR);
	if (cryptmem_fd < 0) {
		fprintf(stderr, "Failed to open cryptmem device\n");
		return -1;
	}

	// Set our parameterized TTL for cryptmem through ioctl and the cryptmem
	// header file ioctl macros.
	int res;
	if ((res = ioctl(cryptmem_fd, CRYPTMEM_IOCTL_SET_TTL, &ttl)), res < 0) {
		fprintf(stderr, "Failed to set TTL: %s", strerror(errno));
		close(cryptmem_fd);
		return -1;
	}

	// Open a file handle to /dev/urandom to generate our random key.
	FILE *urandom = fopen("/dev/urandom", "r");
	if (urandom != NULL) {
		// Read random bytes into our key and close /dev/urandom.
		size_t bytes = fread(key.key, 1, sizeof(key.key), urandom);
		fclose(urandom);

		// Confirm bytes read matches our expectations.
		if (bytes != sizeof(key.key)) {
			fprintf(stderr, "Failed to read enough random data for key\n");
			close(cryptmem_fd);
			return -1;
		}

		// Finally, we use cryptmem's ioctl and ioctl macros to register our key
		//  as the key to our private cryptmem cryptographic store.
		if (ioctl(cryptmem_fd, CRYPTMEM_IOCTL_SET_KEY, &key) < 0) {
			fprintf(stderr, "Failed to set encryption key: %s\n",
					strerror(errno));
			close(cryptmem_fd);
			return -1;
		}
	} else {
		// an error occurred opening /dev/urandom and we return a fatal exit
		fprintf(stderr, "Failed to open /dev/urandom: %s\n", strerror(errno));
		close(cryptmem_fd);
		return -1;
	}

	// xxx ioctl CRYPTMEM_IOCTL_CLEAR_ALL to flush cryptmem buffer

	// We've successfully initialized cryptmem, we return success to proceed
	// further.
	return 0;
}

/**
 * Store CryptChat server's message structure in the cryptmem device driver. We
 * use cryptmem's write(2) to write, and flatten, the message as a cryptmem
 * entry with TTL associated with this write.
 */
int store(const msg_t *msg) {
	// precondition check: /dev/cryptmem is open
	if (cryptmem_fd < 0) {
		return -1;
	}

	// debug: inspect entry state
	DPRINT("msg->client=%s, msg->buf=%s", msg->client, msg->buf);
	// DDUMP(msg, sizeof(msg_t), "msg");

	// write to /dev/cryptmem and confirm bytes written matches our expectations
	ssize_t bytes = write(cryptmem_fd, msg, sizeof(msg_t));
	// DPRINT("bytes expect: %zu", sizeof(msg_t));
	// DPRINT("bytes actual: %ld", bytes);

	if (bytes != sizeof(msg_t)) {
		fprintf(stderr, "Failed to write message to cryptmem");
		return -1;
	}

	return 0;
}

/**
 * Retrieve any messages we've stored in /dev/cryptmem. We always lseek to the
 * beginning of cryptmem and read from oldest to newest. We do this so that we
 * can display all the messages we've stored from oldest to newest to our
 * chat clients. The caller is responsible for providing a minimum count for the
 * messages to be read. We return the actual count read (recall: messages may
 * expire from the TTL).
 */
int retrieve(msg_t *msgs, int count) {
	// precondition check: /dev/cryptmem is open
	if (cryptmem_fd < 0) {
		fprintf(stderr, "cryptmem invalid file descriptor\n");
		return -1;
	}

	// keep resetting file position to the beginning of /dev/cryptmem on each
	// retrieval, so we can display all messages in the cryptmem buffer.
	if (lseek(cryptmem_fd, 0, SEEK_SET) < 0) {
		fprintf(stderr, "Failed to seek to beginning of cryptmem\n");
		return -1;
	}

	// read(2) from /dev/cryptmem. We'll be able to unroll our flattened bytes
	// into our message structure's memory layout (assumming we're consistent);
	// if we can't, then we're in a severely corrupted state with our API.
	ssize_t bytes = read(cryptmem_fd, msgs, count * sizeof(msg_t));
	if (bytes < 0) {
		// <0 is a read error
		fprintf(stderr, "Failed to read messages from cryptmem: %s\n",
				strerror(errno));
		return -1;
	}

#ifdef DEBUG
	if (bytes % sizeof(msg_t) == 0) {
		for (int i = 0; i < bytes; i += sizeof(msg_t)) {
			// DDUMP(msgs, sizeof(msg_t), "msg");
		}
	}
#endif
	assert(bytes % sizeof(msg_t) == 0);

	// return the amount of messages read
	return bytes / sizeof(msg_t);
}

/**
 * Broadcasts a flattened message string to all connected clients on the
 * server's socket. Uses send(2) to send over all client's connected to the
 * socket.
 *
 * @note CRITICAL SECTION: Accesses the global clients array that client threads
 * are spawned into. We mutex this operation so there's no race condition from
 * client threads.
 *
 * @pre msg_t's are flattened by their alignment into a C-string.
 *
 * @post Clients are expected to know the server's flattening alignment and
 * parse accordingly.
 *
 * @param char *client_msgs	All msg_t's flattened into a C-string.
 *
 * @param int size			The amount of bytes of the flattened messages to
 * 							send to the clients.
 */
void broadcast(char *client_msgs, size_t size) {
	// lock the critical section
	pthread_mutex_lock(&clients_mutex);

	// iterate over the client's array and send(2) to each client.
	for (int i = 0; i < num_clients; i++) {
		if (clients[i].active) {
			DPRINT("size=%zu", size);
			if (send(clients[i].fd, client_msgs, size, 0) < 0) {
				fprintf(stderr, "Failed to send message to client %d\n", i);
				// mark for cleanup - client inactive
				clients[i].active = 0;
			}
		}
	}

	// unlock the critical section
	pthread_mutex_unlock(&clients_mutex);
}

/**
 * Utility function to flatten a single msg_t into a C-string. This
 * function prepends a payload header to prepare that message for broadcast.
 *
 * @pre The caller allocates the C-string with `num + 1` for the payload header
 * this function prepends. We force the caller to pre-allocate so that we can
 * keep sensitive message data on the stack (which is garbled much more than the
 * heap).
 *
 * @post The msg_t is flattened and a payload header is prepended to
 * the flattened C-string.
 *
 * @const msg_t *msg	The msg_t message.
 *
 * @const char *str		The pre-allocated C-string to flatten the msg_t into.
 *
 * @size_t num			The number of msg_t to flatten (this should correspond
 * 						to `(MAX_MSG_SIZE + FMT_SIZE) * num = smsg size`).
 * 						WARNING: This function only flattens ONE msg_t, so this
 * 						is a misnomer intended to be changed on a refactor.
 */
void flatten_msg(const msg_t *msg, char *smsg, size_t num) {
	// setup our alignment size from our API.
	size_t size = MAX_MSG_SIZE + FMT_SIZE;

	// snprintf(3) doesn't explicitly state it pads MULTIPLE NULL bytes,
	// only that it pads the LAST NULL byte. We prepad our
	// flattened string with NULL bytes to guarantee that each
	// alignment section has all trailing NULL bytes.
	memset(smsg, '\0', size * (num + 1));

	// first, embed the payload header
	snprintf(smsg, size, "%s:%zu", CRYPTCHAT_PAYLOAD_HEADER, size * num);
	// DPRINT("client_msgs (HEADER)=%s", client_msgs);

	// format with timestamp and sender name for client broadcast
	time_t time = msg->timestamp;
	// xxx what time to display in?
	struct tm *t = localtime(&time);

	//
	snprintf(smsg + (size * num), size, "[%02d:%02d:%02d] %s: %s\n", t->tm_hour,
			 t->tm_min, t->tm_sec, msg->client, msg->buf);
}

// thread to read messages from cryptmem and broadcast them
void *reader(void *arg) {
	msg_t msgs[MAX_MSG_COUNT];

	// the reader thread has its own running loop
	while (running) {
		// retrieve messages from /dev/cryptmem
		int count = retrieve(msgs, MAX_MSG_COUNT);

		if (count < 0) {
			// we don't have an error condition here; the main thread handles
			// error conditions. if there's an error with cryptmem (there
			// shouldn't be), we simply sleep and try again.
			fprintf(stderr,
					"Error retrieving messages, retrying in 1 second\n");
			sleep(1);
			continue;
		}

		// we read messages from /dev/cryptmem. we now need to flatten into a
		// single string to broadcast to each client. the client is expected to
		// know the alignments of the string to display the messages
		if (count > 0) {
			size_t size = MAX_MSG_SIZE + FMT_SIZE;
			char client_msgs[size * (count + 1)];

			// snprintf(3) doesn't explicitly state it pads MULTIPLE NULL bytes,
			// only that it pads the LAST NULL byte. We prepad our
			// flattened string with NULL bytes to guarantee that each
			// alignment section has all trailing NULL bytes.
			memset(client_msgs, '\0', size * (count + 1));

			// first, embed information about the payload
			snprintf(client_msgs, size, "%s:%zu", CRYPTCHAT_PAYLOAD_HEADER,
					 size * count);
			DPRINT("client_msgs (HEADER)=%s", client_msgs);

			// accumulate each msg_t and flatten into a single string
			for (int i = 0; i < count; i++) {
				DPRINT("msg[%d].client=%s, msg[%d].buf=%s", i, msgs[i].client,
					   i, msgs[i].buf);

				// format with timestamp and sender name
				time_t time = msgs[i].timestamp;
				// xxx what time to display in?
				struct tm *t = localtime(&time);

				snprintf(client_msgs + (size * (i + 1)), size,
						 "[%02d:%02d:%02d] %s: %s\n", t->tm_hour, t->tm_min,
						 t->tm_sec, msgs[i].client, msgs[i].buf);
				DPRINT("client_msgs (PAYLOAD)=%s",
					   client_msgs + (size * (i + 1)));
			}

			// finally, broadcast to each active client
			broadcast(client_msgs, sizeof(client_msgs));
		}

		// sleep to avoid busy-waiting
		sleep(1);
	}

	return NULL;
}

// cleanup disconnected client
void cleanup_client(int idx) {
	// lock critical section
	pthread_mutex_lock(&clients_mutex);

	// only cleanup if the client is marked active
	if (clients[idx].active) {
		// send leave message
		msg_t leave;
		strncpy(leave.client, "Server", sizeof(leave.client));

		snprintf(leave.buf, sizeof(leave.buf), "%s has left the chat",
				 clients[idx].name);
		leave.timestamp = time(NULL);

		// store and broadcast leave message
		store(&leave);
		size_t num = 1;
		size_t size = MAX_MSG_SIZE + FMT_SIZE;
		char sleave[size * (num + 1)];
		flatten_msg(&leave, sleave, num);
		broadcast(sleave, sizeof(sleave));

		// close and cleanup
		close(clients[idx].fd);
		clients[idx].active = 0;

		// update num_clients
		// NOTE: if the client was the last index, then we need special handling
		// so that we don't include inactive clients in our num_clients; we
		// iterate down our clients array until we find the true last active
		// client and set num_clients accordingly
		if (idx == num_clients - 1) {
			int new_max = -1;
			for (int i = num_clients - 2; i >= 0; i--) {
				if (clients[i].active) {
					new_max = i;
					break;
				}
			}
			num_clients = new_max + 1;
		}
	}

	// unlock critical section
	pthread_mutex_unlock(&clients_mutex);
}

// handle a new client connection
void *handle_client(void *arg) {
	int client_fd = (int)(intptr_t)arg;
	DPRINT("Entered");

	// display our chat server welcome message
	char welcome[CRYPTCHAT_WELCOME_MSG_SIZE];
	snprintf(welcome, sizeof(welcome),
			 "Connected to CryptChat. Message expiry: %d seconds",
			 DEFAULT_TTL_SEC);

	send(client_fd, welcome, CRYPTCHAT_WELCOME_MSG_SIZE, 0);

	// get the client's display name
	char name[32];
	ssize_t bytes = recv(client_fd, name, sizeof(name), 0);
	if (bytes <= 0) {
		close(client_fd);
		return NULL;
	}

	// remove any newlines from the client pressing the "enter" key and replace
	// with a terminator
	char *newline = strchr(name, '\n');
	if (newline != NULL) {
		*newline = '\0';
	}

	// ensure NULL-terminated if not already from newline
	name[bytes] = '\0';
	DPRINT("name: %s", name);

	// add client to list
	// critical section: lock
	pthread_mutex_lock(&clients_mutex);

	// find the next inactive client and set as active with this client's file
	// descriptor and name. Initialize idx as a sentinel value, so that we can
	// check later if we didn't have room in our clients array for them to
	// connect
	int idx = -1;
	for (int i = 0; i < MAX_CLIENTS; i++) {
		if (!clients[i].active) {
			idx = i;
			clients[i].fd = client_fd;
			strncpy(clients[i].name, name, sizeof(clients[i].name));
			DPRINT("name=%s, clients[%d].name=%s", name, i, clients[i].name);
			clients[i].active = 1;
			if (i >= num_clients) {
				num_clients = i + 1;
			}
			break;
		}
	}

	// critical section: unlock
	pthread_mutex_unlock(&clients_mutex);

	// we didn't have room for the client to connect, so we send them a message
	// saying the chat server is full and return out
	if (idx == -1) {
		const char *err = "Sorry, unable to connect: Max clients exceeded\n";
		send(client_fd, err, strlen(err), 0);
		close(client_fd);
		return NULL;
	}

	// we did have room for the client to connect, so we send them the
	// successful join message
	msg_t join;
	strncpy(join.client, "Server", sizeof(join.client));
	DPRINT("join.client=%s", join.client);

	snprintf(join.buf, sizeof(join.buf), "%s has joined the chat", name);
	join.timestamp = time(NULL);

	// store and broadcast the join message
	store(&join);
	size_t num = 1;
	size_t size = MAX_MSG_SIZE + FMT_SIZE;
	char sjoin[size * (num + 1)];
	flatten_msg(&join, sjoin, num);
	broadcast(sjoin, sizeof(sjoin));

	// the client is now connected and on their own thread (this). main client
	// handling loop:
	char buf[MAX_MSG_SIZE];
	while (running) {
		// receive any messages from the client
		bytes = recv(client_fd, buf, sizeof(buf) - 1, 0);

		// xxx the return of recv has many false negatives, so we need to be
		// careful here.
		if (bytes <= 0) {
			// client disconnected
			break;
		}

		// remove newline if present
		newline = strchr(buf, '\n');
		if (newline != NULL) {
			*newline = '\0';
		}

		// fill out the remainder of the buffer with NULL pads, so we have a
		// clean (no garbage) buffer.
		buf[bytes] = '\0';
		memset(buf + bytes, '\0', sizeof(buf) - bytes);

		// xxx this is handled on the client's end:
		// if (strcmp(buf, "/quit") == 0 || strcmp(buf, "/exit") == 0) {}

		// process their message and metadata into a message structure
		msg_t msg;
		strncpy(msg.client, clients[idx].name, sizeof(msg.client));
		DPRINT("msg.client=%s, clients[%d].name=%s", msg.client, idx,
			   clients[idx].name);
		strncpy(msg.buf, buf, sizeof(msg.buf));
		msg.timestamp = time(NULL);

		// store the message in /dev/cryptchat's cryptographic store
		store(&msg);
	}

	// client is disconnecting: cleanup
	cleanup_client(idx);

	DPRINT("Exited");

	return NULL;
}

int start(int ttl) {
	// initialize cryptmem:
#ifdef TEST
	cryptmem_fd = open("/tmp/cryptchat-test", O_RDWR | O_CREAT | O_TRUNC, 0666);
#else
	int res;
	if ((res = init_cryptmem(ttl)), res < 0) {
		fprintf(stderr,
				"Failed to initialize cryptmem device driver. Error: %d\n",
				res);
		return -1;
	}
#endif

	// set up the server's socket file descriptor
	int sockfd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (sockfd < 0) {
		fprintf(stderr, "Failed to create server socket");
		close(cryptmem_fd);
		return -1;
	}

	// set up socket address
	struct sockaddr_un server_addr;
	memset(&server_addr, 0, sizeof(server_addr));
	server_addr.sun_family = AF_UNIX;
	strncpy(server_addr.sun_path, CRYPTCHAT_SOCK_PATH,
			sizeof(server_addr.sun_path) - 1);

	// remove socket file if it already exists
	unlink(CRYPTCHAT_SOCK_PATH);

	// bind socket
	if (bind(sockfd, (struct sockaddr *)&server_addr, sizeof(server_addr)) <
		0) {
		fprintf(stderr, "Failed to bind server socket");
		close(sockfd);
		close(cryptmem_fd);
		return -1;
	}

	// establish a listener on the socket
	if (listen(sockfd, 5) < 0) {
		fprintf(stderr, "Failed to listen on server socket");
		close(sockfd);
		close(cryptmem_fd);
		return -1;
	}

	fprintf(stdout,
			"CryptChat server started on %s with message expiry %d seconds\n",
			CRYPTCHAT_SOCK_PATH, ttl);

	// default initialize clients array
	memset(clients, 0, sizeof(clients));

	// start message reader thread
	if (pthread_create(&msgth, NULL, reader, NULL) != 0) {
		fprintf(stderr, "Failed to create message reader thread");
		close(sockfd);
		close(cryptmem_fd);
		return -1;
	}

	// set up the poll fd to listen to client connections on the socket
	struct pollfd pfd = {.fd = sockfd, .events = POLLIN};

	// main server loop - accept client connections
	while (running) {
		// timeout for poll, in ms. 1 second timeout to have a nice balance
		// between client's getting their connection accepted immediately, but
		// not polling any more than good feedback to the client.
		int timeout = 1000;
		int res = poll(&pfd, 1, timeout);

		// poll error handling:
		if (res < 0) {
			if (errno == EINTR) {
				// interrupted by signal - continue
				continue;
			}
			fprintf(stderr, "poll failed");
			break;
		}

		if (res == 0) {
			// timeout - check if server is still running
			continue;
		}

		if (pfd.revents & POLLIN) {
			// accept new connection
			int client_fd = accept(sockfd, NULL, NULL);
			if (client_fd < 0) {
				fprintf(stderr, "Failed to accept connection");
				continue;
			}

			// we received a new connection, spin the client handling off on
			// their own thread
			pthread_t client_th;
			int thret = pthread_create(&client_th, NULL, handle_client,
									   (void *)(intptr_t)client_fd);
			if (thret != 0) {
				fprintf(stderr, "Failed to create client thread");
				close(client_fd);
				continue;
			}

			// client runs in detached parallel thread - we don't need to join
			// it, it will handle it's cleanup on the global clients array when
			// it exits.
			pthread_detach(client_th);
		}
	}

	// cleanup:
	close(sockfd);
	unlink(CRYPTCHAT_SOCK_PATH);

	// wait for message reader thread to finish
	pthread_join(msgth, NULL);

	// close cryptmem
	close(cryptmem_fd);

#ifdef TEST
	remove("/tmp/cryptchat-test");
#endif

	return 0;
}

int main(int argc, char **argv) {
	unsigned int ttl = DEFAULT_TTL_SEC;

	// we accept a user-specified TTL other than our default from /dev/cryptmem
	if (argc > 1) {
		ttl = atoi(argv[1]);
		if (ttl <= 0) {
			fprintf(stderr, "Invalid TTL value, using default: %d\n",
					DEFAULT_TTL_SEC);
			ttl = DEFAULT_TTL_SEC;
		}
	}

	// send exit signals to our signal handler to handle a clean exit
	signal(SIGINT, exit_handler);
	signal(SIGTERM, exit_handler);

	DPRINT("ttl: %u", ttl);

	// run main start procedure
	return start(ttl);
}
