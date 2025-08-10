/**************************************************************
* GitHub-Name:: agge3
*
* File:: baxter_tyler_HW6_client.c
*
* Description:: CryptChat client that connects to CryptChat server via the
* server's socket, displays chat messages in a ncurses UI, and sends stdin from
* the input window to the server.
*
**************************************************************/

#include "baxter_tyler_HW6_cryptchat.h"
#include "baxter_tyler_HW6_util.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <ncurses.h>

#define INPUT_HEIGHT 3

static volatile int running = 1;
static WINDOW *chat_win;
static WINDOW *input_win;
static char username[32];
static char input[MAX_MSG_SIZE];

/**
 * Exit handler for CryptChat client. We forward exit signals from the OS to
 * this function via signal(2) to handle a clean exit.
 */
void exit_handler(int sig) { running = 0; }

/**
 * Initializes CryptChat client ncurses UI. This function handles the
 * initialization of ncurses and setting up the window context of CryptChat
 * client windows. It also draws the first displayed window frame.
 */
void init_ui() {
	// initialize the ncurses screen (window context)
	initscr();

	// assign context settings
	cbreak();			  // no line buffering
	noecho();			  // don't echo back input
	keypad(stdscr, TRUE); // enable keypad input
	curs_set(0);		  // hide cursor

	// get the screen dimensions
	int max_y;
	int max_x;
	getmaxyx(stdscr, max_y, max_x);

	// create the chat window (everything, but the input window)
	chat_win = newwin(max_y - INPUT_HEIGHT, max_x, 0, 0);
	scrollok(chat_win, TRUE);
	box(chat_win, 0, 0);

	// create the input window (a small input window at the bottom)
	input_win = newwin(INPUT_HEIGHT, max_x, max_y - INPUT_HEIGHT, 0);
	box(input_win, 0, 0);

	// draw initial ui
	refresh();
	wrefresh(chat_win);
	wrefresh(input_win);
}

/**
 * Cleanup function for CryptChat client. This function handles freeing ncurses
 * resources and other allocated resources; to be called of exit.
 */
void cleanup() {
	if (chat_win != NULL) {
		delwin(chat_win);
	}
	if (input_win != NULL) {
		delwin(input_win);
	}
	endwin();
}

/**
 * Draws the user's input prompt in the input window.
 */
void draw_prompt() {
	// clear the old window
	werase(input_win);

	// draw the new prompt
	box(input_win, 0, 0);
	mvwprintw(input_win, 1, 1, "%s > ", username);

	// refresh with new frame
	wrefresh(input_win);
}

/**
 * Handles user input in the input window. This function is to be called when
 * poll(2) receives an event on stdin. From there, this function keeps the input
 * UI display consistent, accumulates the input, and then sends the completed
 * input to the CryptChat server.
 */
int handle_input(int sockfd) {
	// clear any old input, we've received a new event
	memset(input, 0, sizeof(input));

	// get the input window dimensions
	int max_y;
	int max_x;
	getmaxyx(input_win, max_y, max_x);

	// +1 for username terminator, +3 for " > " => +4
	int prompt_len = strlen(username) + 4;

	// -2 for border
	int max_input = max_x - prompt_len - 2;

	// our current position and current character
	int pos = 0;
	int ch;

	// draw prompt one last time before input handling and then display cursor
	// for input handling
	draw_prompt();
	curs_set(1);

	// read input character by character to show proper cursor
	while ((ch = wgetch(input_win)) != '\n' && running) {
		// handle backspace
		if ((ch == KEY_BACKSPACE || ch == 127) && pos > 0) {
			// if we have input when backspace is pressed, then we need to
			// adjust our input and redraw with the new input. we decrement
			// position and terminate new position into input
			pos--;
			input[pos] = '\0';
			// handle regular typed character
		} else if (ch >= 32 && ch <= 126 && pos < max_input &&
				   pos < MAX_MSG_SIZE - 1) {
			input[pos++] = ch;
			input[pos] = '\0';
		}

		// after we've handled the character, we need to redraw the prompt and
		// the new input, handling cursor position (from backspace) accordingly.
		// NOTE: we need to unroll our prompt routine here, because this draw
		// procedure needs to be drawn all in one frame to be correct.
		werase(input_win);
		box(input_win, 0, 0);

		mvwprintw(input_win, 1, 1, "%s > ", username);
		mvwprintw(input_win, 1, prompt_len, "%s", input);

		// adjust cursor and finally redraw frame
		wmove(input_win, 1, prompt_len + pos);
		wrefresh(input_win);
	}

	// hide cursor again and redraw prompt after input handling
	curs_set(0);
	draw_prompt();

	// if we received an exit signal at any point during input handling then
	// return out and don't send bad input to the server
	if (!running) {
		// terminating input is overkill here, but we invalidate the input
		// string nonetheless
		input[0] = '\0';
		return -1;
	}

	// if the user typed CryptChat's exit command (/exit or /quit), then we
	// don't send that to the server and instead display our exit message to the
	// user; then we exit.
	if (strncmp(input, "/quit", 5) == 0 || strncmp(input, "/exit", 5) == 0) {
		// fprintf(stdout, "Exiting CryptChat...");

		werase(chat_win);
		box(input_win, 0, 0);
		mvwprintw(chat_win, 1, 1, "Exiting CryptChat...");
		wrefresh(chat_win);

		// sleep for 1 second before exiting, so the user can see the exit
		// message before the ncurses ui closes
		sleep(1);
		return -1;
	}

	// send the user's message to the server
	if (send(sockfd, input, strlen(input), 0) < 0) {
		fprintf(stderr, "Failed to send message. Exiting CryptChat...\n");

		// there should never be an error on the socket. Something's wrong with
		// the server or the socket, and we just exit from error
		werase(chat_win);
		box(input_win, 0, 0);
		mvwprintw(chat_win, 1, 1,
				  "Failed to send message to server. Exiting CryptChat...");
		wrefresh(chat_win);

		sleep(1);
		return -1;
	}

	return 0;
}

/**
 * Displays the flattened message string line-by-line in the chat window for
 * each message.
 *
 * @pre The flattened message string is aligned by our API's
 * CRYPTCHAT_PAYLOAD_MSG_SIZE for each message, and the amount of messages
 * matches caller's count
 *
 * @param char *msgs	The flattened message string containing the messages.
 * @param int count		The amount of messages.
 *
 * @return int			0 on successful display; -1 on error (signifies an exit
 * 						condition for the CryptChat client application).
 */
int display_chat(char *msgs, int count) {
	// precondition check:
	if (msgs == NULL || count <= 0) {
		// nothing to do, return success
		return 0;
	}

#ifdef DEBUG
	for (int i = 0; i < count; i++) {
		// DPRINT("msg[%d]=%s", i, msgs + (i * (MAX_MSG_SIZE + FMT_SIZE)));
	}
#endif

	// get the chat window dimensions
	int max_y;
	int max_x;
	getmaxyx(chat_win, max_y, max_x);

	// clear the previous chat window and redraw its outline box (we redisplay
	// all the messages from the server on each poll - the server is our store;
	// and cryptmem is the server's store).
	werase(chat_win);
	box(chat_win, 0, 0);

	// calculate how much available space we have on our draw canvas
	int avail_lines = max_y - 2;
	int avail_cols = max_x - 2;

	// skip the oldest messages in the caller's messages if we don't have enough
	// screen space to display all
	int skip = (count > avail_lines) ? (count - avail_lines) : 0;

	// setup our message buffer for displaying line-by-line
	int bufsz = CRYPTCHAT_PAYLOAD_MSG_SIZE;
	int bufidx = 0;

	// loop until we're either out of messages or out of screen space (we've
	// truncated so these should align)
	int cidx = skip;
	int lidx = 1;
	while (cidx < count && lidx < max_y - 1) {
		char *ptr = msgs + (cidx * bufsz);

		if (strlen(ptr) > avail_cols) {
			// we only display line width. we indicate that a message was
			// truncated to line width by "...".
			// TODO: line-wrap so we display multiple lines
			char trunc[avail_cols + 1];
			strncpy(trunc, ptr, avail_cols - 3);
			trunc[avail_cols - 3] = '.';
			trunc[avail_cols - 2] = '.';
			trunc[avail_cols - 1] = '.';
			trunc[avail_cols] = '\0';
			mvwprintw(chat_win, lidx, 1, "%s", trunc);
		} else {
			mvwprintw(chat_win, lidx, 1, "%s", ptr);
		}

		cidx++;
		lidx++;
	}

	// after we're done buffering the window frame, refresh with the new frame
	wrefresh(chat_win);

	// return success; we've successfully displayed our chat from messages.
	return 0;
}

/**
 * This function handles the receipt (displaying the server's messages) of an
 * event on the server's file descriptor.
 *
 * @pre An event has been received from the server's file descriptor.
 *
 * @return int	-1 if exit event from server; 0 if continue event from server.
 */
int rec_server(int sockfd) {
	ssize_t bytes = 0;

	// 1. receive header information about the payload
	char header[MAX_MSG_SIZE + FMT_SIZE];
	bytes = recv(sockfd, header, sizeof(header), 0);
	// DPRINT("header=%s, sizeof(header)=%zu, bytes=%zu", header,
	// sizeof(header), bytes);

	// bytes <0 is an error from the server; bytes <1 is a closed connection
	// from the server. Either case is a fatal signal, so we exit.
	// NOTE: we have two different switches: (1) stderr and (2) print to
	// ncurses. we've moved to ncurses for our display, but we keep the code for
	// stderr commented out so we can easily switch it back on.
	if (bytes < 0) {
		// fprintf(stderr, "Failed to receive message");

		mvwprintw(chat_win, 1, 1, "Failed to receive message");
		wrefresh(chat_win);
		return -1;
	}
	if (bytes < 1) {
		// fprintf(stdout, "Server closed connection");

		mvwprintw(chat_win, 1, 1, "Server closed connection");
		wrefresh(chat_win);
		return -1;
	}

	// 2. we've received the header, now parse it for the size of the payload
	char *tok = strtok(header, ":");

	// 2.1. confirm the server's event matches the payload header. we ALWAYS
	// receive this first.
	if (tok == NULL || strcmp(tok, CRYPTCHAT_PAYLOAD_HEADER) != 0) {
		// fprintf(stderr, "Bad server payload header\n");

		mvwprintw(chat_win, 1, 1, "Bad server payload header");
		wrefresh(chat_win);
		return 0;
	}

	tok = strtok(NULL, ":");

	// 2.2. extract the size of the payload from the payload header. the header
	// ALWAYS comes in this format; we should not fail here.
	if (tok == NULL) {
		// fprintf(stderr, "Bad server payload header content\n");

		mvwprintw(chat_win, 1, 1, "Bad server payload header content\n");
		wrefresh(chat_win);
		return 0;
	}

	int size = atoi(tok);
	if (size <= 0) {
		// fprintf(stderr, "Bad server payload count\n");

		mvwprintw(chat_win, 1, 1, "Bad server payload count");
		wrefresh(chat_win);
		return 0;
	}

	// 3. we've received the payload header. now, extract the payload with the
	// known size and display it.
	// NOTE: Due to our API, the server sends the payload size as amount of
	// bytes, but our display_chat takes amount of messages (more intuitive for
	// display_chat), so we divide bytes by the message size supplied by
	// CryptChat's header file before sending the payload to display_chat.
	char msgs[size];
	bytes = recv(sockfd, msgs, sizeof(msgs), 0);
	// DPRINT("bytes=%zu, sizeof(msgs)=%zu", bytes, sizeof(msgs));

	// ensure our actual recv matches what we expect
	if (bytes != sizeof(msgs)) {
		fprintf(stderr, "Bad server payload content\n");

		mvwprintw(chat_win, 1, 1, "Bad server payload content");
		wrefresh(chat_win);
		return 0;
	}

	// display_chat routine handles displaying of chat in the chat window.
	display_chat(msgs, size / CRYPTCHAT_PAYLOAD_MSG_SIZE);
	return 0;
}

/**
 * Handles the CryptChat client greeting, including receiving the server's
 * welcome message, populating username with the user's display name, and
 * drawing initial greeting state of the UI.
 *
 * @pre The CryptChat client is connected to the server and the ncurses UI is
 * initialized.
 *
 * @remark This function does NOT send the user's display name to the server; it
 * only populates username. We don't send here,
 * because the final send handshake with the server is its own separate
 * validation not associated with the greeting.
 */
int greeting(int sockfd) {
	// our precondition is we're connected to the server: draw successful
	// connection message to the chat window as part of the greeting
	size_t welcome_idx = 1;
	mvwprintw(chat_win, 1, welcome_idx++, "Connected to CryptChat server");
	wrefresh(chat_win);

	// receive the welcome message and display it:
	char welcome[CRYPTCHAT_WELCOME_MSG_SIZE];
	ssize_t bytes = recv(sockfd, welcome, sizeof(welcome), 0);
	if (bytes != sizeof(welcome)) {
		// We always expect to receive the server's welcome message first; don't
		// accept an unexpected string and instead exit with error.
		// fprintf(stderr, "Failed to receive welcome message\n");

		mvwprintw(chat_win, 1, welcome_idx++,
				  "Failed to receive welcome message from server");
		return -1;
	}
	mvwprintw(chat_win, 1, welcome_idx++, "%s", welcome);
	wrefresh(chat_win);

	// next, set username:
	mvwprintw(input_win, 1, 1, "Enter display name: ");
	wrefresh(input_win);
	echo();
	// wgetnstr always NULL-terminates, so we leave room for that.
	wgetnstr(input_win, username, sizeof(username) - 1);
	noecho();

	return 0;
}

int main(int argc, char **argv) {
	// send exit signals to our signal handler to handle a clean exit
	signal(SIGINT, exit_handler);
	signal(SIGTERM, exit_handler);

	// setup our client socket to CryptChat's server socket
	char *path = CRYPTCHAT_SOCK_PATH;
	int sockfd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (sockfd < 0) {
		fprintf(stderr, "Failed to create socket");
		return -1;
	}

	struct sockaddr_un addr = {0};
	addr.sun_family = AF_UNIX;
	strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

	// connect to CryptChat server via the socket
	if (connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		fprintf(stderr, "Failed to connect to server");
		close(sockfd);
		exit(EXIT_FAILURE);
	}

	// initialize the ncurses ui - we are now responsible for those resources
	init_ui();

	if (greeting(sockfd) < 0) {
		cleanup();
		close(sockfd);
		exit(EXIT_FAILURE);
	}

	// send our display name to the CryptChat server
	// DPRINT("username=%s", username);
	if (send(sockfd, username, sizeof(username), 0) != sizeof(username)) {
		cleanup();
		close(sockfd);
		exit(EXIT_FAILURE);
	}

	// after getting the display name, immediately refresh with the user's
	// prompt. This clears the old "enter display name: " input window and shows
	// our normal operation input window.
	draw_prompt();

	// setup our poll file descriptors for our main poll loop: fd 0 is for
	// receiving input from stdin; fd 1 is for receiving messages from the
	// server's socket.
	struct pollfd pfds[2] = {
		{.fd = STDIN_FILENO, .events = POLLIN, .revents = 0},
		{.fd = sockfd, .events = POLLIN, .revents = 0}};

	// main loop:
	while (running) {
		// timeout for poll, in ms. 0.1 second timeout to check if we're still
		// running before continuing.
		int timeout = 100;
		int pres = poll(pfds, 2, timeout);

		// poll error handling:
		if (pres < 0) {
			if (errno == EINTR) {
				continue;
			}
			fprintf(stderr, "poll failed");
			break;
		}

		if (pres == 0) {
			// timeout - check if we should still be running
			continue;
		}

		// check for input from stdin:
		if (pfds[0].revents & POLLIN) {
			if (handle_input(sockfd) < 0) {
				break;
			} else {
				continue;
			}
		}

		// check for messages from server over sockfd:
		if (pfds[1].revents & POLLIN) {
			if (rec_server(sockfd) < 0) {
				break;
			} else {
				continue;
			}
		}
	}

	// cleanup and exit:
	cleanup();
	close(sockfd);
	return 0;
}
