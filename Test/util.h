/**************************************************************
* GitHub-Name:: agge3
*
* File:: baxter_tyler_HW6_util.h
*
* Description:: Utility macros for CryptChat.
*
**************************************************************/

#ifndef _UTIL_H
#define _UTIL_H

#include "baxter_tyler_HW6_cryptchat.h"

#include <stdio.h>

/**
 * Debug print. nop if DEBUG is turned off. Prints the file, line, and function
 * associated with where the DPRINT was called in. Includes a user specified
 * message optionally.
 *
 * Thanks to this thread for giving inspiration on file, line, and function.
 * @credit
 * https://stackoverflow.com/questions/1644868/define-macro-for-debug-printing-in-c
 */
#ifdef DEBUG
#define DPRINT(fmt, ...)                                                       \
	do {                                                                       \
		fprintf(stderr, "[DEBUG] %s:%d: %s: " fmt "\n", __FILE__, __LINE__,    \
				__func__, ##__VA_ARGS__);                                      \
	} while (0)
#else
#define DPRINT(fmt, ...) ((void)0)
#endif

/**
 * Dumps the bytes ptr points to as memory dump of the pointer. For debugging
 * memory dumps and comparing with hexdumps of disk.
 */
#ifdef DEBUG
#define DDUMP(ptr, size, name)                                                 \
	do {                                                                       \
		fprintf(stderr, "[DEBUG] %s:%d: %s: %s DUMP:\n", __FILE__, __LINE__,   \
				__func__, (name));                                             \
                                                                               \
		size_t dd_sz = (size_t)(size);                                         \
		uint8_t *dump_buf = (uint8_t *)(ptr);                                  \
                                                                               \
		for (size_t dd_i = 0; dd_i < dd_sz; dd_i += 16) {                      \
			fprintf(stderr, "%04zx: ", dd_i);                                  \
                                                                               \
			for (size_t dd_j = 0; dd_j < 16; ++dd_j) {                         \
				if (dd_j == 8) {                                               \
					fprintf(stderr, " ");                                      \
				}                                                              \
				if (dd_i + dd_j < dd_sz) {                                     \
					fprintf(stderr, "%02x ", dump_buf[dd_i + dd_j]);           \
				} else {                                                       \
					fprintf(stderr, "   ");                                    \
				}                                                              \
			}                                                                  \
                                                                               \
			fprintf(stderr, "\n");                                             \
		}                                                                      \
	} while (0)
#else
#define DDUMP(ptr, size, name) ((void)0)
#endif

#endif // _UTIL_H
