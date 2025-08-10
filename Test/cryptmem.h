/**************************************************************
* GitHub-Name:: agge3
*
* File:: baxter_tyler_HW6_cryptchat.h
*
* Description:: cryptmem device driver's interface file to provide client's
* with the device driver API.
*
**************************************************************/

#ifndef _CRYPTMEM_H
#define _CRYPTMEM_H

#include <stddef.h>
#include <stdint.h>

/* cryptmem device macros */
#define DEV_NAME "cryptmem"
#define DEV_PATH "/dev/cryptmem"

#define CRYPTMEM_PPOS_INVALID ((loff_t) - 1)

/* Documentation/userspace-api/ioctl/ioctl-number.rst */
#define CRYPTMEM_IOC_MAGIC 'x'
#define CRYPTMEM_IOCTL_SET_TTL _IOW(CRYPTMEM_IOC_MAGIC, 1, unsigned int)
#define CRYPTMEM_IOCTL_GET_STAT                                                \
	_IOR(CRYPTMEM_IOC_MAGIC, 2, struct cryptmem_stat)
#define CRYPTMEM_IOCTL_SET_KEY _IOW(CRYPTMEM_IOC_MAGIC, 3, struct cryptmem_key)
#define CRYPTMEM_IOCTL_CLEAR_ALL _IO(CRYPTMEM_IOC_MAGIC, 4)
#define CRYPTMEM_IOCTL_SET_SIZE _IOW(CRYPTMEM_IOC_MAGIC, 5, long)

/* crypto macros */
#define AES_KEY_SIZE 32 // AES-256
#define AES_BLOCK_SIZE 16

/* type and limit macros */
#define DEFAULT_ENTRY_SIZE 1024			 // 1K default entry size
#define MAX_ENTRY_SIZE (1 * 1024 * 1024) // 1M max entry size

#define DEFAULT_MEM_SIZE (10 * 1024 * 1024) // 10M default memory size
#define MAX_MEM_SIZE (100 * 1024 * 1024)	// 100M max memory size

#define DEFAULT_TTL_SEC 3600 // 1H default TTL
#define MAX_TTL_SEC 86400	 // 24H max TTL

/*
 * @struct cryptmem_key
 * Container for the cryptographic key.
 */
struct cryptmem_key {
	uint8_t key[AES_KEY_SIZE];
};

/**
 * @struct cryptmem_user_entry
 * Container for userspace representation of an entry.
 */
struct cryptmem_user_entry {
	void *buf;
	size_t len;
};

#endif // _CRYPTMEM_H
