/**************************************************************
* GitHub-Name:: agge3
* Project:: Assignment 6 - Device Driver
*
* File:: cryptmem.c
*
* Description:: cryptmem device driver for encrypted TTL volatile buffer.
*
**************************************************************/

// CREDIT: Thanks for the skeleton device driver:
// https://www.kernel.org/doc/html/v4.18/driver-api/usb/writing_usb_driver.html
// https://linux-kernel-labs.github.io/refs/heads/master/labs/kernel_api.html
// https://www.science.smith.edu/~nhowe/262/oldlabs/module.html

#include <asm-generic/errno.h>
#include <crypto/skcipher.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

/* cryptmem device macros */
#define DEV_NAME "cryptmem"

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

/* Linux kernel module macros/setup */
MODULE_LICENSE("GPL");
MODULE_AUTHOR("agge3");
MODULE_DESCRIPTION("/dev/cryptmem - encrypted TTL volatile buffer");
MODULE_VERSION("1.0");

/* Local macros */
//#define DEBUG

#ifdef DEBUG
#define DPRINT(fmt, ...)                                                       \
	do {                                                                       \
		pr_info("cryptmem [DEBUG]: %s:%d: %s: " fmt, __FILE__, __LINE__,       \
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
		pr_info("cryptmem [DEBUG]: %s:%d: %s: %s DUMP: ", __FILE__, __LINE__,  \
				__func__, (name));                                             \
                                                                               \
		size_t dd_sz = (size_t)(size);                                         \
		u8 *dump_buf = (u8 *)(ptr);                                            \
		char dd_str[3 * dd_sz + 1];                                            \
		size_t dd_idx = 0;                                                     \
                                                                               \
		for (size_t dd_i = 0; dd_i < dd_sz; dd_i++) {                          \
			dd_idx += snprintf(dd_str + dd_idx, sizeof(dd_str) - dd_idx,       \
							   "%02x ", dump_buf[dd_i]);                       \
		}                                                                      \
		dd_str[dd_idx] = '\0';                                                 \
		pr_info("%s\n", dd_str);                                               \
	} while (0)
#else
#define DDUMP(ptr, size, name) ((void)0)
#endif

/* cryptmem data structures */
/**
 * @struct cryptmem_entry
 * An entry stores a buffer with a TTL in a list, for eviction when the TTL
 * expires.
 */
struct cryptmem_entry {
	struct list_head node;
	char *buf;	// this entry's buffer
	size_t len; // length of this entry's buffer
	size_t padded_len;
	ktime_t expiry;		   // expiry (TTL) of this entry
	u8 iv[AES_BLOCK_SIZE]; // initialization vector of this entry for crypto
};

/**
 * @struct cryptmem_key
 * Container for the cryptographic key.
 */
struct cryptmem_key {
	u8 key[AES_KEY_SIZE];
};

/**
 * @struct cryptmem_user_entry
 * Container for userspace representation of an entry.
 */
struct cryptmem_user_entry {
	void __user *buf;
	size_t len;
};

/**
 * @struct cryptmem_cursor
 * Stores cursor information for llseek. Cursor will point at the current entry
 * in cryptmem's entry list and the index into that entry's buffer. This gives
 * our clients a canonical llseek API for accessing entries (i.e., they can just
 * llseek like a normal read and not worry about the implementation details of
 * each entry's expiry).
 *
 * @warning index is currently unimplemented, because that forces a ton of
 * bookkeeping. Our cursor points at each entry in the list. The client is
 * responsibile for indexing based on entries (NOT index into a buffer).
 *
 * @var loff_t entry The current entry in our entry list the cursor is pointing
 * at.
 *
 * @var loff_t index The current index into the buffer of the entry.
 */
struct cryptmem_cursor {
	loff_t entry;
	struct list_head *node;
	loff_t index;
};

/* cryptmem globals */
/* The cryptographic lock is global, because we use it globally in cryptmem's
 * initialization, to only acquire one instance of the resource.
 */
static DEFINE_MUTEX(crypto_lock);

/*
 * @struct cryptmem_file
 * cryptmem file private data.
 *
 * Each instance of open opens a unique instance of cryptmem for the client.
 * Their file private data associated with the open contains their unique
 * cryptographic volatile memory buffer with the cryptmem device.
 *
 * @var struct cryptmem_cursor	Contains the cursor information of where the
 * client currently points in their cryptmem buffer.
 * @note We only keep track of their offset into cryptmem's entry list, NOT
 * their offset into a virtual buffer.
 */
struct cryptmem_file {
	struct list_head lst;
	struct mutex lock;
	size_t lst_size;
	size_t mem_size;
	size_t max_entry_size;
	size_t max_mem_size;
	size_t ttl;
	struct crypto_skcipher *skcipher;
	struct skcipher_request *req;
	struct cryptmem_key key;
	bool key_set;
	struct cryptmem_cursor cursor;
};

/* Utility functions */
/*
 * Returns len rounded up to an AES block size.
 */
static size_t aes_block_size(size_t len) {
	DPRINT("Entered");

	return ((len / AES_BLOCK_SIZE) + 1) * AES_BLOCK_SIZE;
}

// Applies PKCS #7 padding up to padded_len for CMS.
static int pkcs_pad(char *buf, size_t len, size_t padded_len) {
	DPRINT("Entered");

	u8 pad = (u8)(padded_len - len);
	DPRINT("len=%zu, padded_len=%zu, pad=%u", len, padded_len, pad);

	if (pad < 1 || pad > AES_BLOCK_SIZE) {
		pr_err("cryptmem: failed to PKCS #7 pad");
		return -EINVAL;
	}

	memset(buf + len, pad, pad);
	DPRINT("Exited");
	return 0;
}

// Removes PKCS #7 padding up to padded_len on a CMS.
static int pkcs_rmpad(char *buf, size_t *len, size_t padded_len) {
	DPRINT("Entered");

	if (buf == NULL || len == NULL) {
		pr_err("cryptmem: pkcs_rmpad bad preconditions");
		return -EINVAL;
	}

	if (padded_len < 1 || padded_len % AES_BLOCK_SIZE != 0) {
		pr_err("cryptmem: pkcs_rmpad bad preconditions");
		return -EINVAL;
	}

	u8 rmpad = (u8)buf[padded_len - 1];

	if (rmpad < 1 || rmpad > AES_BLOCK_SIZE || padded_len < rmpad) {
		pr_err("cryptmem: invalid PKCS #7 padding");
		return -EINVAL;
	}

	// validate padding
	for (int i = padded_len - rmpad; i < padded_len; i++) {
		if (buf[i] != rmpad) {
			pr_err("cryptmem: failed to remove PKCS #7 padding");
			return -EINVAL;
		}
	}

	*len = padded_len - rmpad;
	DPRINT("Exited");
	return 0;
}

/*
 * Generates a random initialization vector.
 */
static void gen_iv(u8 *iv) {
	DPRINT("Entered");

	get_random_bytes(iv, AES_BLOCK_SIZE);

	DPRINT("Exited");
}

/* cryptmem internal routines */
/*
 * Evicts expired entries or entries that exceed memory size for this file data
 * instance.
 */
static void cryptmem_evict(struct cryptmem_file *priv, loff_t *ppos) {
	DPRINT("Entered");

	struct cryptmem_entry *entry;
	struct cryptmem_entry *tmp;
	ktime_t now = ktime_get();

	mutex_lock(&priv->lock);
	// first, evict expired entries
	int pos = 0;
	list_for_each_entry_safe(entry, tmp, &priv->lst, node) {
		if (ktime_compare(now, entry->expiry) >= 0) {
			list_del(&entry->node);
			priv->lst_size--;
			priv->mem_size -= entry->padded_len;

			if (pos < *ppos) {
				*ppos = --priv->cursor.entry;
			} else if (pos == *ppos) {
				priv->cursor.entry = CRYPTMEM_PPOS_INVALID;
				*ppos = priv->cursor.entry;
				priv->cursor.node = &priv->lst;
			}

			memzero_explicit(entry->buf, entry->padded_len);
			kfree(entry->buf);
			kfree(entry);
		}
	}

	// next, if needed, evict oldest entries (first entries added to list) until
	// we're below max_mem_size.
	while (priv->mem_size > priv->max_mem_size && !list_empty(&priv->lst)) {
		// NOTE: we don't need or_null here because our while loop condition
		// guarantees that the list won't be empty. max_mem_size cannot be <0,
		// so we always have at least one entry in the list.
		entry = list_first_entry(&priv->lst, struct cryptmem_entry, node);

		list_del(&entry->node);
		priv->lst_size--;
		priv->mem_size -= entry->padded_len;

		memzero_explicit(entry->buf, entry->padded_len);
		kfree(entry->buf);
		kfree(entry);
	}
	mutex_unlock(&priv->lock);

	// NULL dangling pointers
	entry = NULL;
	tmp = NULL;

	DPRINT("Exited");
}

/*
 * Clears all entries for this file data instance.
 */
static void cryptmem_clear(struct cryptmem_file *priv) {
	DPRINT("Entered");

	struct cryptmem_entry *entry;
	struct cryptmem_entry *tmp;

	mutex_lock(&priv->lock);
	list_for_each_entry_safe(entry, tmp, &priv->lst, node) {
		list_del(&entry->node);
		priv->lst_size--;
		priv->mem_size -= entry->padded_len;

		kfree(entry->buf);
		kfree(entry);
	}

	// sanity check:
	if (!list_empty(&priv->lst)) {
		pr_warn("cryptmem: clear called, but list is not empty\n");
	}
	if (priv->lst_size != 0) {
		pr_warn("cryptmem: clear called, but list size is not 0. Size: %zu\n",
				priv->lst_size);
	}
	if (priv->mem_size != 0) {
		pr_warn("cryptmem: clear called, but memory size is not 0. Size: %zu\n",
				priv->mem_size);
	}
	mutex_unlock(&priv->lock);

	// NULL dangling pointers
	entry = NULL;
	tmp = NULL;

	DPRINT("Exited");
}

/**
 * Initializes the cryptographic store for this file data instance.
 */
static int cryptmem_init_crypto(struct cryptmem_file *priv) {
	DPRINT("Entered");

	// allocate skcipher and request
	priv->skcipher = crypto_alloc_skcipher("cbc(aes)", 0, 0);
	if (IS_ERR(priv->skcipher)) {
		pr_info("cryptmem: could not allocate skcipher handle\n");
		return PTR_ERR(priv->skcipher);
	}

	priv->req = skcipher_request_alloc(priv->skcipher, GFP_KERNEL);
	if (priv->req == NULL) {
		pr_info("cryptmem: could not allocate skcipher request\n");
		crypto_free_skcipher(priv->skcipher);
		return -ENOMEM;
	}

	// generate a temporary key
	get_random_bytes(priv->key.key, AES_KEY_SIZE);

	if (crypto_skcipher_setkey(priv->skcipher, priv->key.key, AES_KEY_SIZE)) {
		pr_err("cryptmem: failed to set key\n");
		skcipher_request_free(priv->req);
		crypto_free_skcipher(priv->skcipher);
		return -EINVAL;
	}



	// don't say key is set; although we use a temporary key to init, the user
	// should set their own key.
	// priv->key_set = true;
	DPRINT("Exited");
	return 0;
}

/**
 * Encrypts the decrypted src into an encrypted dst for this file data
 * instance.
 */
static int cryptmem_encrypt(struct cryptmem_file *priv, char *dst, char *src,
							size_t padded_len, u8 *iv) {
	DPRINT("Entered");

	struct scatterlist sg_src;
	struct scatterlist sg_dst;
	int ret;

	mutex_lock(&crypto_lock);

	DDUMP(iv, AES_BLOCK_SIZE, "iv BEFORE");
	u8 iv_cpy[AES_BLOCK_SIZE];
	memcpy(iv_cpy, iv, AES_BLOCK_SIZE);

	// SOURCE: https://www.kernel.org/doc/html/v4.12/crypto/api-skcipher.html
	// For encryption, the source is treated as the plaintext and the
	// destination is the ciphertext.
	sg_init_one(&sg_src, src, padded_len);
	sg_init_one(&sg_dst, dst, padded_len);
	skcipher_request_set_crypt(priv->req, &sg_src, &sg_dst, padded_len, iv_cpy);

	ret = crypto_skcipher_encrypt(priv->req);

	mutex_unlock(&crypto_lock);

	DDUMP(iv, AES_BLOCK_SIZE, "iv AFTER");

	DDUMP(src, padded_len, "src");
	DDUMP(dst, padded_len, "dst");

	DPRINT("Exited");
	return ret;
}

/**
 * Decrypts the encrypted src into an decrypted dst for this file data instance.
 */
static int cryptmem_decrypt(struct cryptmem_file *priv, char *dst, char *src,
							size_t padded_len, u8 *iv) {
	DPRINT("Entered");

	struct scatterlist sg_src;
	struct scatterlist sg_dst;
	int ret;

	mutex_lock(&crypto_lock);

	DDUMP(iv, AES_BLOCK_SIZE, "iv BEFORE");
	u8 iv_cpy[AES_BLOCK_SIZE];
	memcpy(iv_cpy, iv, AES_BLOCK_SIZE);

	// SOURCE: https://www.kernel.org/doc/html/v4.12/crypto/api-skcipher.html
	// For a decryption operation, the use is reversed - the source is the
	// ciphertext and the destination is the plaintext.
	sg_init_one(&sg_src, src, padded_len);
	sg_init_one(&sg_dst, dst, padded_len);
	skcipher_request_set_crypt(priv->req, &sg_src, &sg_dst, padded_len, iv_cpy);

	ret = crypto_skcipher_decrypt(priv->req);

	DDUMP(iv, AES_BLOCK_SIZE, "iv AFTER");

	mutex_unlock(&crypto_lock);

	DDUMP(src, padded_len, "src");
	DDUMP(dst, padded_len, "dst");

	DPRINT("Exited");
	return ret;
}

/* cryptmem Linux device driver file operations */
static int cryptmem_open(struct inode *inode, struct file *file) {
	DPRINT("Entered");

	struct cryptmem_file *priv;
	int ret;

	priv = vmalloc(sizeof(struct cryptmem_file));
	if (priv == NULL) {
		return -ENOMEM;
	}

	INIT_LIST_HEAD(&priv->lst);
	mutex_init(&priv->lock);
	priv->lst_size = 0;
	priv->mem_size = 0;
	priv->max_entry_size = DEFAULT_ENTRY_SIZE;
	priv->max_mem_size = DEFAULT_MEM_SIZE;
	priv->ttl = DEFAULT_TTL_SEC;
	priv->key_set = false;
	priv->cursor.entry = 0;
	priv->cursor.node = &priv->lst;
	priv->cursor.index = 0;

	// initializes the cryptographic members of this file data instance
	ret = cryptmem_init_crypto(priv);
	if (ret != 0) {
		vfree(priv);
		return ret;
	}

	file->private_data = priv;

	DPRINT("Exited");
	return 0;
}

static loff_t cryptmem_llseek(struct file *file, loff_t offset, int whence) {
	struct cryptmem_file *priv = file->private_data;

	if (priv == NULL) {
		return -EINVAL;
	}

	DPRINT("Entered: offset=%lld, whence=%d", offset, whence);

	switch (whence) {
	case SEEK_SET:
		if (offset < 0) {
			return -EINVAL;
		}
		priv->cursor.entry = offset;

		// xxx handling index into buffer is complicated here
		// priv->cursor.index = 0;

		break;

	case SEEK_CUR:
		loff_t new_pos = priv->cursor.entry + offset;
		if (new_pos < 0 || new_pos > priv->lst_size) {
			return -EINVAL;
		}
		priv->cursor.entry = new_pos;
		break;

	case SEEK_END:
		priv->cursor.entry = priv->lst_size;
		break;

	default:
		return -EINVAL;
	}

	file->f_pos = priv->cursor.entry;
	return priv->cursor.entry;
}

static ssize_t cryptmem_write(struct file *file, const char __user *buf,
							  size_t count, loff_t *ppos) {
	DPRINT("Entered");

	struct cryptmem_file *priv = file->private_data;
	struct cryptmem_entry *entry = NULL;
	char *raw = NULL;
	size_t blksz;
	ktime_t now = ktime_get();

	// precondition check:
	if (priv == NULL) {
		return -EINVAL;
	}

	// check if key is set
	if (!priv->key_set) {
		return -ENOKEY;
	}

	if (count > priv->max_entry_size) {
		// we have a max buffer size the client can write to cryptmem, so they
		// can't write arbitrarily large messages to our device driver. return
		// MSGSIZE error if they try to exceed that.
		return -EMSGSIZE;
	}

	// always see if we can cleanup expired entries when a client tries to add a
	// new one.
	cryptmem_evict(priv, ppos);

	if (count == 0) {
		// if client wanted to write 0 bytes, return 0 bytes written
		return 0;
	}

	// calculate round-up to the next AES block size for CMS padding
	blksz = aes_block_size(count);

	mutex_lock(&priv->lock);
	if (priv->mem_size + blksz > priv->max_mem_size) {
		mutex_unlock(&priv->lock);
		return -ENOSPC;
	}

	// allocate kernel memory for client's buffer
	// we use virtual memory - we don't deal with hardware and don't need direct
	// address memory
	// we use kernel memory - we don't want our memory accessed from userspace,
	// and we want it protected by the kernel.
	raw = kmalloc(blksz, GFP_KERNEL);
	if (raw == NULL) {
		mutex_unlock(&priv->lock);
		return -ENOMEM;
	}

	// copy and pad data
	if (copy_from_user(raw, buf, count)) {
		kfree(raw);
		mutex_unlock(&priv->lock);
		return -EFAULT;
	}

	if (pkcs_pad(raw, count, blksz)) {
		kfree(raw);
		mutex_unlock(&priv->lock);
		return -EINVAL;
	}

	entry = kmalloc(sizeof(struct cryptmem_entry), GFP_KERNEL);
	if (entry == NULL) {
		kfree(raw);
		mutex_unlock(&priv->lock);
		return -ENOMEM;
	}

	// generate a random IV
	gen_iv(entry->iv);

	entry->buf = kmalloc(blksz, GFP_KERNEL);
	if (entry->buf == NULL) {
		kfree(raw);
		kfree(entry);
		mutex_unlock(&priv->lock);
		return -ENOMEM;
	}

	// encrypt the data with AES
	DDUMP(entry->iv, AES_BLOCK_SIZE, "entry->iv");
	DPRINT("entry=%p, entry->iv=%p", entry, entry->iv);
	if (cryptmem_encrypt(priv, entry->buf, raw, blksz, entry->iv)) {
		pr_err("cryptmem: encryption failed\n");
		kfree(raw);
		kfree(entry->buf);
		kfree(entry);
		mutex_unlock(&priv->lock);
		return -EIO;
	}

	// setup our entry
	entry->len = count;
	entry->padded_len = blksz;
	entry->expiry = ktime_add_ns(now, (s64)priv->ttl * NSEC_PER_SEC);

	list_add_tail(&entry->node, &priv->lst);
	priv->lst_size++;
	priv->mem_size += entry->padded_len;
	mutex_unlock(&priv->lock);

	kfree(raw);

	// xxx handling index into the entries forces a lot of overhead, so we just
	// simply record our "index" as the current entry we're on. We expect our
	// clients to know this and operate accordingly.
	*ppos = ++priv->cursor.entry;

	DPRINT("Exited");
	return count;
}

static ssize_t cryptmem_read(struct file *file, char __user *buf, size_t count,
							 loff_t *ppos) {
	DPRINT("Entered");

	struct cryptmem_file *priv = file->private_data;
	struct cryptmem_entry *entry;

	char *kbuf = NULL;
	size_t mycount = 0;
	int ret = 0;

	// precondition check:
	if (priv == NULL) {
		return -EINVAL;
	}

	if (count < 0) {
		return -EINVAL;
	}

	// check if key is set
	if (!priv->key_set) {
		return -ENOKEY;
	}

	// evict first
	// NOTE: We could evict during our iteration below to save list iterations,
	// but we evict here so (1) we always use our encapsulated eviction API for
	// that procedure and (2) we guarantee the list of purged of expired entries
	// before we read.
	DPRINT("priv->lst_size (BEFORE): %zu", priv->lst_size);
	cryptmem_evict(priv, ppos);
	DPRINT("priv->lst_size (AFTER): %zu", priv->lst_size);

	// validate seek cursor
	if (*ppos < 0) {
		return -EPIPE;
	}

	if (*ppos > priv->lst_size) {
		return -EINVAL;
	}

	if (count < 1) {
		// if the client tried to read 0 bytes, then we return 0 bytes read.
		return mycount;
	}

	// allocate buffer in kernel to store decrypted data; to be copied into
	// userspace after we're done
	kbuf = vmalloc(count);
	if (kbuf == NULL) {
		return -ENOMEM;
	}

	// Our read procedure has the following notable stipulations:
	// 	(1) All entries are padded up to AES_BLOCK_SIZE for encryption, so we
	// 	need to eat that space and only accumlate the actual (unpadded) length
	// 	of the entry.
	// 	(2) We store our "entries" (which are actually just a contiguous buffer)
	// 	in a list; this is for our TTL expiry. We need to unroll the entries
	// 	back into a contiguous buffer.
	mutex_lock(&priv->lock);
	DPRINT("priv->cursor.entry=%lld, *ppos=%lld", priv->cursor.entry, *ppos);
	size_t pos = 0;
	list_for_each_entry(entry, &priv->lst, node) {
		DPRINT("list iteration");

		// skip entries until we arrive at client's seek position
		if (pos < *ppos) {
			pos++;
			continue;
		}

		// NOTE: We only read in entries: Everything in count after our entry
		// offset is not read in this read request; the client is responsible
		// for providing a count that correlates to number of entries.
		// exit when this entry will exceed caller's count
		if (mycount + entry->len > count) {
			break;
		}

		// we allocate heap memory for the buffer, even though we could probably
		// handle it on the stack for consistently small entries, because our
		// client's entry size may be larger than we'd want to handle on the
		// stack.
		// xxx revisit using vmalloc here, because that may be a conflict with
		// scatterlist.
		// xxx watch out for stack overflow
		char *dec = kmalloc(entry->padded_len, GFP_KERNEL);
		if (dec == NULL) {
			mutex_unlock(&priv->lock);
			vfree(kbuf);
			return -ENOMEM;
		}

		// decrypt the data
		DDUMP(entry->iv, AES_BLOCK_SIZE, "entry->iv");
		DPRINT("entry=%p, entry->iv=%p", entry, entry->iv);
		if (cryptmem_decrypt(priv, dec, entry->buf, entry->padded_len,
							 entry->iv)) {
			mutex_unlock(&priv->lock);
			pr_err("cryptmem: decryption failed\n");
			vfree(kbuf);
			kfree(dec);
			return -EBADMSG;
		}

		// remove padding
		size_t len;
		ret = pkcs_rmpad(dec, &len, entry->padded_len);
		if (ret != 0 || len != entry->len) {
			mutex_unlock(&priv->lock);
			pr_err("cryptmem: encryption padding removal failed\n");
			vfree(kbuf);
			kfree(dec);
			return -EBADMSG;
		}

		// copy to output buffer
		memcpy(kbuf + mycount, dec, entry->len);
		mycount += entry->len;
		*ppos = ++priv->cursor.entry;
		pos++;

		if (dec != NULL) {
			kfree(dec);
			dec = NULL;
		}
	}
	mutex_unlock(&priv->lock);

	// copy to userspace
	if (mycount > 0) {
		if (copy_to_user(buf, kbuf, mycount)) {
			vfree(kbuf);
			return -EFAULT;
		}
	}

	if (kbuf != NULL) {
		vfree(kbuf);
		kbuf = NULL;
	}

	DPRINT("Exited");
	return mycount;
}

static long cryptmem_ioctl(struct file *file, unsigned int cmd,
						   unsigned long arg) {
	DPRINT("ioctl received cmd: %u", cmd);

	DPRINT("CRYPTMEM_IOCTL_SET_TTL: %zu", CRYPTMEM_IOCTL_SET_TTL);
	DPRINT("CRYPTMEM_IOCTL_SET_KEY: %zu", CRYPTMEM_IOCTL_SET_KEY);
	DPRINT("CRYPTMEM_IOCTL_CLEAR_ALL: %u", CRYPTMEM_IOCTL_CLEAR_ALL);

	struct cryptmem_file *priv = file->private_data;
	int ret = 0;

	if (priv == NULL) {
		return -EINVAL;
	}

	switch (cmd) {
	case CRYPTMEM_IOCTL_SET_TTL: {
		DPRINT("SET_TTL ioctl: Entered");
		unsigned int new_ttl;

		if (copy_from_user(&new_ttl, (void __user *)arg, sizeof(new_ttl)) !=
			0) {
			pr_err("cryptmem: copy_from_user failed");
			return -EFAULT;
		}

		DPRINT("SET_TTL ioctl user ttl: %u", new_ttl);

		if (new_ttl > MAX_TTL_SEC) {
			pr_err("cryptmem: user ttl is >MAX_TTL_SEC");
			return -EINVAL;
		}

		priv->ttl = new_ttl;

		DPRINT("SET_TTL ioctl: Exited");
		break;
	}

	case CRYPTMEM_IOCTL_SET_KEY: {
		DPRINT("SET_KEY ioctl: Entered");
		struct cryptmem_key new_key;

		if (copy_from_user(&new_key, (void __user *)arg, sizeof(new_key)) !=
			0) {
			pr_err("cryptmem: copy_from_user failed");
			return -EFAULT;
		}

		DPRINT("SET_KEY ioctl received");

		mutex_lock(&crypto_lock);

		// set the new key
		memcpy(priv->key.key, new_key.key, AES_KEY_SIZE);

		// apply key to cipher
		ret =
			crypto_skcipher_setkey(priv->skcipher, priv->key.key, AES_KEY_SIZE);
		if (ret != 0) {
			mutex_unlock(&crypto_lock);
			pr_err("cryptmem: user key rejected by cipher");
			return -EKEYREJECTED;
		}

		priv->key_set = true;
		mutex_unlock(&crypto_lock);

		// clear all existing entries as they can't be decrypted with new
		// key
		cryptmem_clear(priv);

		DPRINT("SET_KEY ioctl: Exited");
		break;
	}

	case CRYPTMEM_IOCTL_CLEAR_ALL: {
		DPRINT("CLEAR_ALL ioctl: Entered");
		cryptmem_clear(priv);
		DPRINT("CLEAR_ALL ioctl: Exited");

		break;
	}

	default: {
		DPRINT("ioctl: default");
		return -ENOTTY;
	}
	}

	DPRINT("ioctl exited");

	return ret;
}

static int cryptmem_release(struct inode *inode, struct file *file) {
	DPRINT("Entered");
	// clear the entire cryptmem store on release
	struct cryptmem_file *priv = file->private_data;

	if (priv != NULL) {
		cryptmem_clear(priv);
		if (priv->req != NULL) {
			DPRINT("priv->req != NULL");
			skcipher_request_free(priv->req);
		}
		if (priv->skcipher != NULL) {
			DPRINT("priv->skcipher != NULL: Entered");
			crypto_free_skcipher(priv->skcipher);
			DPRINT("priv->skcipher != NULL: Exited");
		}

		vfree(priv);
		DPRINT("vfree(priv): Exited");
	}
	DPRINT("priv != NULL: Exited");
	DPRINT("Exited");
	DPRINT("Exited");

	return 0;
}

static const struct file_operations cryptmem_fops = {
	.owner = THIS_MODULE,
	.open = cryptmem_open,
	.read = cryptmem_read,
	.write = cryptmem_write,
	.unlocked_ioctl = cryptmem_ioctl,
	.compat_ioctl = cryptmem_ioctl,
	.release = cryptmem_release,
	.llseek = cryptmem_llseek,
};

// ---------------------- Init / Exit ----------------------

static struct miscdevice cryptmem_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = DEV_NAME,
	.fops = &cryptmem_fops,
	.mode = 0666,
};

static int __init cryptmem_init(void) {
	int ret;

	ret = misc_register(&cryptmem_dev);
	pr_info("cryptmem: device registered successfully\n");

	DPRINT("Successfully initialized");

	return ret;
}

static void __exit cryptmem_exit(void) {
	misc_deregister(&cryptmem_dev);

	pr_info("cryptmem: device unregistered successfully\n");
}

module_init(cryptmem_init);
module_exit(cryptmem_exit);
