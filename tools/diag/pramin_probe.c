/*
 * pramin_probe.c - Driverless L2-evicting seeded PRAMIN VRAM probe for GA100.
 *
 * Uses BAR0 NV_PBUS_BAR0_WINDOW (0x001700) + PRAMIN 1 MiB aperture (0x700000)
 * to sweep >= 64 MiB (> 40-48 MiB GA100 L2 cache) with deterministic 64-bit
 * PRNG patterns, then reads back and reports exact bad-word counts as JSON.
 *
 * Usage: pramin_probe <bdf> [sweep_mib=64]
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define BAR0_SPAN 0x01000000UL
#define NV_PBUS_BAR0_WINDOW 0x001700U
#define PRAMIN_BASE 0x700000U
#define WINDOW_BYTES (1024U * 1024U)
#define BASE_VRAM_MB 128U  /* start above low reserved/WPR region */

static inline uint32_t rd32(volatile uint8_t *bar, uint32_t off) {
    return *(volatile uint32_t *)(bar + off);
}
static inline void wr32(volatile uint8_t *bar, uint32_t off, uint32_t val) {
    *(volatile uint32_t *)(bar + off) = val;
}
static inline uint32_t pattern32(uint32_t mb, uint32_t word_idx) {
    uint32_t x = (mb * 0x9E3779B1U) ^ (word_idx * 0x85EBCA77U) ^ 0xA55A1357U;
    x ^= x >> 16;
    x *= 0x7FEB352DU;
    x ^= x >> 15;
    return x;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <bdf> [sweep_mib]\n", argv[0]);
        return 2;
    }
    const char *bdf = argv[1];
    unsigned int sweep_mib = (argc > 2) ? (unsigned int)atoi(argv[2]) : 64U;
    if (sweep_mib < 52U) sweep_mib = 52U; /* must exceed 48 MiB L2 */

    char drv_path[256];
    snprintf(drv_path, sizeof(drv_path), "/sys/bus/pci/devices/%s/driver", bdf);
    struct stat drv_st;
    if (lstat(drv_path, &drv_st) == 0) {
        fprintf(stderr, "REFUSED: PCI device %s has a bound kernel driver (%s)\n", bdf, drv_path);
        return 2;
    } else if (errno != ENOENT) {
        fprintf(stderr, "REFUSED: cannot verify driverless state for %s (%s: errno=%d)\n", bdf, drv_path, errno);
        return 2;
    }

    char path[256];
    snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/resource0", bdf);
    int fd = open(path, O_RDWR | O_SYNC);
    if (fd < 0) {
        perror("open resource0");
        return 2;
    }
    volatile uint8_t *bar = (volatile uint8_t *)mmap(NULL, BAR0_SPAN, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (bar == MAP_FAILED) {
        perror("mmap BAR0");
        close(fd);
        return 2;
    }

    uint32_t boot0 = rd32(bar, 0);
    if ((boot0 & 0xFFF00000U) != 0x17000000U) {
        fprintf(stderr, "Not a GA100 BAR0 (BOOT0=0x%08X)\n", boot0);
        munmap((void *)bar, BAR0_SPAN);
        close(fd);
        return 2;
    }

    uint32_t saved_win = rd32(bar, NV_PBUS_BAR0_WINDOW);
    const uint32_t words_per_mb = WINDOW_BYTES / 4U;

    /* Final driverless check immediately before first BAR0 PRAMIN write (closes TOCTOU race) */
    if (lstat(drv_path, &drv_st) == 0 || errno != ENOENT) {
        fprintf(stderr, "REFUSED: kernel driver bound or unreadable for %s before PRAMIN write (errno=%d)\n", bdf, errno);
        munmap((void *)bar, BAR0_SPAN);
        close(fd);
        return 2;
    }

    /* Pass 1: Write all MiB slices (evicts entire L2 before Pass 2 begins) */
    for (unsigned int m = 0; m < sweep_mib; ++m) {
        uint64_t phys_addr = ((uint64_t)(BASE_VRAM_MB + m)) << 20;
        wr32(bar, NV_PBUS_BAR0_WINDOW, (uint32_t)(phys_addr >> 16));
        (void)rd32(bar, NV_PBUS_BAR0_WINDOW);
        volatile uint32_t *win = (volatile uint32_t *)(bar + PRAMIN_BASE);
        for (uint32_t i = 0; i < words_per_mb; ++i) {
            win[i] = pattern32(m, i);
        }
    }

    /* Pass 2: Read back and count mismatches */
    unsigned long long total_words = 0;
    unsigned long long bad_words = 0;
    for (unsigned int m = 0; m < sweep_mib; ++m) {
        uint64_t phys_addr = ((uint64_t)(BASE_VRAM_MB + m)) << 20;
        wr32(bar, NV_PBUS_BAR0_WINDOW, (uint32_t)(phys_addr >> 16));
        (void)rd32(bar, NV_PBUS_BAR0_WINDOW);
        volatile uint32_t *win = (volatile uint32_t *)(bar + PRAMIN_BASE);
        for (uint32_t i = 0; i < words_per_mb; ++i) {
            uint32_t got = win[i];
            if (got != pattern32(m, i)) bad_words++;
            total_words++;
        }
    }

    wr32(bar, NV_PBUS_BAR0_WINDOW, saved_win);
    munmap((void *)bar, BAR0_SPAN);
    close(fd);

    double pct = total_words ? ((double)bad_words * 100.0 / (double)total_words) : 100.0;
    printf("{\"bdf\": \"%s\", \"sweep_mib\": %u, \"total_words\": %llu, \"bad_words\": %llu, \"bad_pct\": %.4f}\n",
           bdf, sweep_mib, total_words, bad_words, pct);
    return bad_words == 0 ? 0 : 1;
}
