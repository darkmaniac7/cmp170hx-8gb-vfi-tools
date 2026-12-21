/*
 * pcie_p2p_bench.cu - Fleet pinned H2D/D2H and safe intra-NUMA / same-root-bridge
 * NxN P2P bandwidth matrix (JSON).
 *
 * SAFETY: Under NVreg_RegistryDwords="ForceP2P=0x11", cudaDeviceCanAccessPeer()
 * reports 1 even across separate CPU sockets / root complexes, where issuing
 * cudaMemcpyPeer() can kernel-panic dual-socket hosts (ALLSPARK.md Part 8).
 * By default this benchmark ONLY runs P2P between GPUs that share BOTH the same
 * sysfs numa_node AND the same /sys/devices/pciXXXX:YY host root bridge.
 * Pass --allow-cross-numa only if you intentionally want cross-socket P2P.
 */
#include <cuda_runtime.h>
#include <ctype.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void normalize_bdf_lower(const char *in, char *out, size_t out_sz) {
    /* CUDA returns 00000000:02:00.0 or 0000:02:00.0; sysfs uses 0000:02:00.0 */
    const char *src = in;
    size_t len = strlen(in);
    if (len == 16 && in[8] == ':') {
        src = in + 4;  /* strip leading 4 zeros of 8-digit domain */
    }
    size_t n = 0;
    while (*src && n + 1 < out_sz) {
        out[n++] = (char)tolower((unsigned char)*src++);
    }
    out[n] = '\0';
}

static int read_sysfs_numa_node(const char *bdf) {
    char path[128];
    snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s/numa_node", bdf);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int node = -1;
    if (fscanf(f, "%d", &node) != 1) node = -1;
    fclose(f);
    return node;
}

static void read_sysfs_root_bridge(const char *bdf, char *out, size_t out_sz) {
    out[0] = '\0';
    char path[128];
    char resolved[PATH_MAX];
    snprintf(path, sizeof(path), "/sys/bus/pci/devices/%s", bdf);
    if (!realpath(path, resolved)) return;
    /* Expected: /sys/devices/pci0000:00/... -> extract "pci0000:00" */
    const char *p = strstr(resolved, "/pci");
    if (!p) return;
    p += 1;  /* skip leading '/' */
    const char *slash = strchr(p, '/');
    size_t n = slash ? (size_t)(slash - p) : strlen(p);
    if (n >= out_sz) n = out_sz - 1;
    memcpy(out, p, n);
    out[n] = '\0';
}

static double measure_copy_gbs(void *dst, const void *src, size_t bytes, cudaMemcpyKind kind, int iters) {
    cudaEvent_t t0, t1;
    cudaEventCreate(&t0);
    cudaEventCreate(&t1);
    cudaMemcpy(dst, src, bytes, kind);  // warmup
    cudaEventRecord(t0, 0);
    for (int i = 0; i < iters; ++i) {
        cudaMemcpy(dst, src, bytes, kind);
    }
    cudaEventRecord(t1, 0);
    cudaEventSynchronize(t1);
    float ms = 0.0f;
    cudaEventElapsedTime(&ms, t0, t1);
    cudaEventDestroy(t0);
    cudaEventDestroy(t1);
    if (ms <= 0.0f) return 0.0;
    return ((double)bytes * (double)iters) / ((double)ms * 1e6);
}

int main(int argc, char **argv) {
    int allow_cross_numa = 0;
    for (int a = 1; a < argc; ++a) {
        if (strcmp(argv[a], "--allow-cross-numa") == 0) {
            allow_cross_numa = 1;
        }
    }

    int count = 0;
    if (cudaGetDeviceCount(&count) != cudaSuccess || count <= 0) {
        fprintf(stderr, "No CUDA devices found\n");
        return 2;
    }

    const size_t bytes = 128ULL * 1024ULL * 1024ULL;
    const int iters = 8;
    void *h_buf = NULL;
    if (cudaMallocHost(&h_buf, bytes) != cudaSuccess) {
        fprintf(stderr, "cudaMallocHost failed\n");
        return 2;
    }

    void **d_bufs = (void **)calloc(count, sizeof(void *));
    double *h2d = (double *)calloc(count, sizeof(double));
    double *d2h = (double *)calloc(count, sizeof(double));
    int *numa = (int *)calloc(count, sizeof(int));
    char (*bdfs)[32] = (char (*)[32])calloc(count, 32);
    char (*roots)[32] = (char (*)[32])calloc(count, 32);

    for (int i = 0; i < count; ++i) {
        char raw_bus[32];
        cudaDeviceGetPCIBusId(raw_bus, sizeof(raw_bus), i);
        normalize_bdf_lower(raw_bus, bdfs[i], sizeof(bdfs[i]));
        numa[i] = read_sysfs_numa_node(bdfs[i]);
        read_sysfs_root_bridge(bdfs[i], roots[i], sizeof(roots[i]));

        cudaSetDevice(i);
        cudaMalloc(&d_bufs[i], bytes);
        h2d[i] = measure_copy_gbs(d_bufs[i], h_buf, bytes, cudaMemcpyHostToDevice, iters);
        d2h[i] = measure_copy_gbs(h_buf, d_bufs[i], bytes, cudaMemcpyDeviceToHost, iters);
    }

    printf("{\"gpu_count\": %d, \"cross_numa_skipped\": %s, \"host_bw_gbs\": [",
           count, allow_cross_numa ? "false" : "true");
    for (int i = 0; i < count; ++i) {
        printf("%s{\"index\": %d, \"bdf\": \"%s\", \"numa_node\": %d, \"root_bridge\": \"%s\", \"h2d_gbs\": %.2f, \"d2h_gbs\": %.2f}",
               i ? ", " : "", i, bdfs[i], numa[i], roots[i], h2d[i], d2h[i]);
    }
    printf("], \"p2p_matrix_gbs\": [");

    for (int i = 0; i < count; ++i) {
        printf("%s[", i ? ", " : "");
        for (int j = 0; j < count; ++j) {
            double bw = 0.0;
            if (i != j) {
                int same_rc = (numa[i] == numa[j]) &&
                              (roots[i][0] != '\0') &&
                              (strcmp(roots[i], roots[j]) == 0);
                if (allow_cross_numa || same_rc) {
                    int can = 0;
                    cudaDeviceCanAccessPeer(&can, i, j);
                    if (can) {
                        cudaSetDevice(i);
                        cudaError_t perr = cudaDeviceEnablePeerAccess(j, 0);
                        if (perr == cudaSuccess || perr == cudaErrorPeerAccessAlreadyEnabled) {
                            cudaGetLastError();
                            cudaEvent_t t0, t1;
                            cudaEventCreate(&t0);
                            cudaEventCreate(&t1);
                            cudaMemcpyPeer(d_bufs[j], j, d_bufs[i], i, bytes);
                            cudaEventRecord(t0, 0);
                            for (int k = 0; k < iters; ++k) {
                                cudaMemcpyPeer(d_bufs[j], j, d_bufs[i], i, bytes);
                            }
                            cudaEventRecord(t1, 0);
                            cudaEventSynchronize(t1);
                            float ms = 0.0f;
                            cudaEventElapsedTime(&ms, t0, t1);
                            if (ms > 0.0f) bw = ((double)bytes * (double)iters) / ((double)ms * 1e6);
                            cudaEventDestroy(t0);
                            cudaEventDestroy(t1);
                        } else {
                            cudaGetLastError();
                        }
                    }
                }
            }
            printf("%s%.2f", j ? ", " : "", bw);
        }
        printf("]");
    }
    printf("]}\n");

    for (int i = 0; i < count; ++i) {
        cudaSetDevice(i);
        cudaFree(d_bufs[i]);
    }
    cudaFreeHost(h_buf);
    free(d_bufs);
    free(h2d);
    free(d2h);
    free(numa);
    free(bdfs);
    free(roots);
    return 0;
}
