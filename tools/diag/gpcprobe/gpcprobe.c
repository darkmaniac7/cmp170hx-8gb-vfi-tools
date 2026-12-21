// SPDX-License-Identifier: GPL-2.0
/*
 * gpcprobe - strictly read-only NVIDIA GPU BAR0 register probe.
 * Adapted from matstatman/gpcprobe for cmpctl v2 live diagnostics.
 *
 * Reads raw BAR0 config registers for up to 16 NVIDIA GPUs, ioremaps 16 MiB
 * read-only, and exposes 32-bit reads via /dev/gpcprobe (zero BAR0 writes).
 */
#include <linux/module.h>
#include <linux/init.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/io.h>
#include <linux/pci.h>
#include <linux/pci_regs.h>
#include <linux/uaccess.h>
#include <linux/string.h>

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Read-only NVIDIA BAR0 register probe for cmpctl v2");

#define GP_IOC_MAGIC 'G'
#define GP_MAX_CARDS 32
struct gp_reg {
	__u32 idx;
	__u32 off;
	__u32 val;
};
struct gp_info {
	__u32 count;
	__u32 bdf[GP_MAX_CARDS];
};
#define GP_IOC_INFO   _IO(GP_IOC_MAGIC, 1)
#define GP_IOC_READ32 _IOWR(GP_IOC_MAGIC, 2, struct gp_reg)

#define BAR_ADDR_MASK 0xfffffff0u
#define BAR_MEM_TYPE_IO 0x01u
#define BAR_MEM_TYPE_64 0x02u

struct gp_card {
	struct pci_dev *pdev;
	void __iomem *map;
	resource_size_t size;
};

static struct gp_card cards[GP_MAX_CARDS];
static int ncards;

static long gp_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct gp_reg r;
	struct gp_info info;
	int i;

	switch (cmd) {
	case GP_IOC_INFO:
		memset(&info, 0, sizeof(info));
		info.count = ncards;
		for (i = 0; i < ncards; i++)
			info.bdf[i] = ((u32)cards[i].pdev->bus->number << 8) |
				       cards[i].pdev->devfn;
		return copy_to_user((void __user *)arg, &info, sizeof(info)) ? -EFAULT : 0;
	case GP_IOC_READ32:
		if (copy_from_user(&r, (void __user *)arg, sizeof(r)))
			return -EFAULT;
		if (r.idx >= (u32)ncards || (r.off & 3u) || r.off > cards[r.idx].size - 4)
			return -EINVAL;
		r.val = readl(cards[r.idx].map + r.off);
		return copy_to_user((void __user *)arg, &r, sizeof(r)) ? -EFAULT : 0;
	default:
		return -ENOTTY;
	}
}

static const struct file_operations gp_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = gp_ioctl,
};

static struct miscdevice gp_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "gpcprobe",
	.fops = &gp_fops,
};

static int __init gp_init(void)
{
	struct pci_dev *pdev = NULL;
	u32 lo, hi;
	u64 start, len = 0x1000000ULL;

	for_each_pci_dev(pdev) {
		if (pdev->vendor != 0x10de || (pdev->class >> 16) != 0x03)
			continue;
		if (ncards >= GP_MAX_CARDS) {
			pci_dev_put(pdev);
			break;
		}
		if (pci_read_config_dword(pdev, PCI_BASE_ADDRESS_0, &lo) || (lo & BAR_MEM_TYPE_IO))
			continue;
		start = lo & BAR_ADDR_MASK;
		if (lo & BAR_MEM_TYPE_64) {
			if (pci_read_config_dword(pdev, PCI_BASE_ADDRESS_0 + 4, &hi))
				continue;
			start |= (u64)hi << 32;
		}
		cards[ncards].map = ioremap(start, len);
		if (!cards[ncards].map)
			continue;
		cards[ncards].pdev = pci_dev_get(pdev);
		cards[ncards].size = len;
		ncards++;
		pr_info("gpcprobe: mapped %s BAR0 @ 0x%llx\n", pci_name(pdev), start);
	}
	if (!ncards)
		return -ENODEV;
	if (misc_register(&gp_dev)) {
		while (ncards--) {
			iounmap(cards[ncards].map);
			pci_dev_put(cards[ncards].pdev);
		}
		return -ENODEV;
	}
	return 0;
}

static void __exit gp_exit(void)
{
	misc_deregister(&gp_dev);
	while (ncards--) {
		iounmap(cards[ncards].map);
		pci_dev_put(cards[ncards].pdev);
	}
}

module_init(gp_init);
module_exit(gp_exit);
