/**************************************************************
* GitHub-Name:: agge3
*
* File:: baxter_tyler_HW6_cryptchat.h
*
* Description:: CryptChat server's interface file to provide client's with the
* CryptChat API.
*
**************************************************************/

#ifndef _CRYPTCHAT_H
#define _CRYPTCHAT_H

#include "baxter_tyler_HW6_cryptmem.h"

#include <stdint.h>
#include <time.h>

// #define DEBUG
// #define TEST

#define CRYPTCHAT_WELCOME_MSG_SIZE 256

#define MAX_MSG_SIZE (DEFAULT_ENTRY_SIZE - 32 - sizeof(size_t) - sizeof(time_t))
#define FMT_SIZE 64
#define CRYPTCHAT_PAYLOAD_MSG_SIZE (MAX_MSG_SIZE + FMT_SIZE)

#define CRYPTCHAT_SOCK_PATH "/tmp/cryptchat.sock"

#define CRYPTCHAT_PAYLOAD_HEADER "CRYPTCHAT_PAYLOAD_SIZE"

#define CRYPTCHAT_CLIENT_SIZE 32

#endif // _CRYPTCHAT_H
