/*
 * ARMv8 Hardware CRC32 & CRC32C (Castagnoli) shash crypto acceleration
 * for MediaTek MT8176 (Cortex-A53 + Cortex-A72) on Linux 3.18.
 *
 * SPDX-License-Identifier: GPL-2.0
 */

#include <asm/hwcap.h>
#include <asm/unaligned.h>
#include <crypto/internal/hash.h>
#include <linux/cpufeature.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>

#define CHKSUM_BLOCK_SIZE	1
#define CHKSUM_DIGEST_SIZE	4

static inline u32 crc32_arm64_le_hw(u32 crc, const u8 *p, unsigned int len)
{
	while (len >= 8) {
		u64 val = get_unaligned_le64(p);
		asm("crc32x %w0, %w0, %x1" : "+r"(crc) : "r"(val));
		p += 8;
		len -= 8;
	}
	if (len & 4) {
		u32 val = get_unaligned_le32(p);
		asm("crc32w %w0, %w0, %w1" : "+r"(crc) : "r"(val));
		p += 4;
	}
	if (len & 2) {
		u16 val = get_unaligned_le16(p);
		asm("crc32h %w0, %w0, %w1" : "+r"(crc) : "r"((u32)val));
		p += 2;
	}
	if (len & 1)
		asm("crc32b %w0, %w0, %w1" : "+r"(crc) : "r"((u32)*p));
	return crc;
}

static inline u32 crc32c_arm64_le_hw(u32 crc, const u8 *p, unsigned int len)
{
	while (len >= 8) {
		u64 val = get_unaligned_le64(p);
		asm("crc32cx %w0, %w0, %x1" : "+r"(crc) : "r"(val));
		p += 8;
		len -= 8;
	}
	if (len & 4) {
		u32 val = get_unaligned_le32(p);
		asm("crc32cw %w0, %w0, %w1" : "+r"(crc) : "r"(val));
		p += 4;
	}
	if (len & 2) {
		u16 val = get_unaligned_le16(p);
		asm("crc32ch %w0, %w0, %w1" : "+r"(crc) : "r"((u32)val));
		p += 2;
	}
	if (len & 1)
		asm("crc32cb %w0, %w0, %w1" : "+r"(crc) : "r"((u32)*p));
	return crc;
}

static int crc32_ce_cra_init(struct crypto_tfm *tfm)
{
	u32 *key = crypto_tfm_ctx(tfm);
	*key = 0;
	return 0;
}

static int crc32c_ce_cra_init(struct crypto_tfm *tfm)
{
	u32 *key = crypto_tfm_ctx(tfm);
	*key = ~0U;
	return 0;
}

static int chksum_setkey(struct crypto_shash *tfm, const u8 *key,
			 unsigned int keylen)
{
	u32 *mctx = crypto_shash_ctx(tfm);

	if (keylen != sizeof(u32)) {
		crypto_shash_set_flags(tfm, CRYPTO_TFM_RES_BAD_KEY_LEN);
		return -EINVAL;
	}
	*mctx = get_unaligned_le32(key);
	return 0;
}

static int chksum_init(struct shash_desc *desc)
{
	u32 *mctx = crypto_shash_ctx(desc->tfm);
	u32 *crcp = shash_desc_ctx(desc);

	*crcp = *mctx;
	return 0;
}

static int crc32_ce_update(struct shash_desc *desc, const u8 *data,
			   unsigned int len)
{
	u32 *crcp = shash_desc_ctx(desc);

	*crcp = crc32_arm64_le_hw(*crcp, data, len);
	return 0;
}

static int crc32_ce_final(struct shash_desc *desc, u8 *out)
{
	u32 *crcp = shash_desc_ctx(desc);

	put_unaligned_le32(*crcp, out);
	return 0;
}

static int crc32_ce_finup(struct shash_desc *desc, const u8 *data,
			  unsigned int len, u8 *out)
{
	u32 *crcp = shash_desc_ctx(desc);

	put_unaligned_le32(crc32_arm64_le_hw(*crcp, data, len), out);
	return 0;
}

static int crc32_ce_digest(struct shash_desc *desc, const u8 *data,
			   unsigned int len, u8 *out)
{
	u32 *mctx = crypto_shash_ctx(desc->tfm);

	put_unaligned_le32(crc32_arm64_le_hw(*mctx, data, len), out);
	return 0;
}

static int crc32c_ce_update(struct shash_desc *desc, const u8 *data,
			    unsigned int len)
{
	u32 *crcp = shash_desc_ctx(desc);

	*crcp = crc32c_arm64_le_hw(*crcp, data, len);
	return 0;
}

static int crc32c_ce_final(struct shash_desc *desc, u8 *out)
{
	u32 *crcp = shash_desc_ctx(desc);

	put_unaligned_le32(~(*crcp), out);
	return 0;
}

static int crc32c_ce_finup(struct shash_desc *desc, const u8 *data,
			   unsigned int len, u8 *out)
{
	u32 *crcp = shash_desc_ctx(desc);

	put_unaligned_le32(~crc32c_arm64_le_hw(*crcp, data, len), out);
	return 0;
}

static int crc32c_ce_digest(struct shash_desc *desc, const u8 *data,
			    unsigned int len, u8 *out)
{
	u32 *mctx = crypto_shash_ctx(desc->tfm);

	put_unaligned_le32(~crc32c_arm64_le_hw(*mctx, data, len), out);
	return 0;
}

static struct shash_alg crc32_ce_algs[] = {
	{
		.setkey		= chksum_setkey,
		.init		= chksum_init,
		.update		= crc32_ce_update,
		.final		= crc32_ce_final,
		.finup		= crc32_ce_finup,
		.digest		= crc32_ce_digest,
		.descsize	= sizeof(u32),
		.digestsize	= CHKSUM_DIGEST_SIZE,
		.base		= {
			.cra_name		= "crc32",
			.cra_driver_name	= "crc32-arm64-ce",
			.cra_priority		= 300,
			.cra_blocksize		= CHKSUM_BLOCK_SIZE,
			.cra_ctxsize		= sizeof(u32),
			.cra_module		= THIS_MODULE,
			.cra_init		= crc32_ce_cra_init,
		}
	},
	{
		.setkey		= chksum_setkey,
		.init		= chksum_init,
		.update		= crc32c_ce_update,
		.final		= crc32c_ce_final,
		.finup		= crc32c_ce_finup,
		.digest		= crc32c_ce_digest,
		.descsize	= sizeof(u32),
		.digestsize	= CHKSUM_DIGEST_SIZE,
		.base		= {
			.cra_name		= "crc32c",
			.cra_driver_name	= "crc32c-arm64-ce",
			.cra_priority		= 300,
			.cra_blocksize		= CHKSUM_BLOCK_SIZE,
			.cra_ctxsize		= sizeof(u32),
			.cra_module		= THIS_MODULE,
			.cra_init		= crc32c_ce_cra_init,
		}
	}
};

static int __init crc32_ce_mod_init(void)
{
	if (!(elf_hwcap & HWCAP_CRC32))
		return -ENODEV;
	return crypto_register_shashes(crc32_ce_algs, ARRAY_SIZE(crc32_ce_algs));
}

static void __exit crc32_ce_mod_exit(void)
{
	crypto_unregister_shashes(crc32_ce_algs, ARRAY_SIZE(crc32_ce_algs));
}

module_init(crc32_ce_mod_init);
module_exit(crc32_ce_mod_exit);

MODULE_DESCRIPTION("ARMv8 hardware CRC32/CRC32C cryptographic acceleration");
MODULE_LICENSE("GPL v2");
MODULE_ALIAS_CRYPTO("crc32");
MODULE_ALIAS_CRYPTO("crc32c");
