/*
 * vram_stress.cu - Full-VRAM multi-pattern SM + CE H2D/D2H memory verifier.
 *
 * Allocates 512 MiB chunks across target fraction of free VRAM, runs 3
 * address-salted 64-bit pattern passes + pinned H2D/D2H copy engine check,
 * and emits JSON including the verified CUDA PCI Bus ID ("bdf").
 *
 * Usage: vram_stress <gpu_index> [fraction=0.94] [passes=2]
 */
#include <cuda_runtime.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static const size_t CHUNK_BYTES = 512ULL * 1024ULL * 1024ULL;

__global__ void fill_pattern(uint64_t *buf, size_t n, uint64_t pat, uint64_t chunk_id) {
    size_t idx = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    size_t stride = (size_t)gridDim.x * blockDim.x;
    for (size_t i = idx; i < n; i += stride) {
        buf[i] = pat ^ (i * 0x9E3779B97F4A7C15ULL) ^ (chunk_id << 48);
    }
}

__global__ void check_pattern(const uint64_t *buf, size_t n, uint64_t pat, uint64_t chunk_id, unsigned long long *errs) {
    size_t idx = (size_t)blockIdx.x * blockDim.x + threadIdx.x;
    size_t stride = (size_t)gridDim.x * blockDim.x;
    unsigned long long local = 0;
    for (size_t i = idx; i < n; i += stride) {
        uint64_t exp = pat ^ (i * 0x9E3779B97F4A7C15ULL) ^ (chunk_id << 48);
        if (buf[i] != exp) local++;
    }
    if (local) atomicAdd(errs, local);
}

int main(int argc, char **argv) {
    int dev = (argc > 1) ? atoi(argv[1]) : 0;
    double frac = (argc > 2) ? atof(argv[2]) : 0.94;
    int passes = (argc > 3) ? atoi(argv[3]) : 2;
    if (frac < 0.05 || frac > 0.98) {
        fprintf(stderr, "Invalid VRAM fraction %.4f (must be between 0.05 and 0.98)\n", frac);
        return 2;
    }
    if (passes < 1) passes = 1;

    cudaError_t cerr = cudaSetDevice(dev);
    if (cerr != cudaSuccess) {
        fprintf(stderr, "cudaSetDevice(%d) failed: %s\n", dev, cudaGetErrorString(cerr));
        return 2;
    }
    char pci_bus_id[64] = {0};
    cerr = cudaDeviceGetPCIBusId(pci_bus_id, sizeof(pci_bus_id), dev);
    if (cerr != cudaSuccess) {
        fprintf(stderr, "cudaDeviceGetPCIBusId(%d) failed: %s\n", dev, cudaGetErrorString(cerr));
        return 2;
    }

    size_t free_b = 0, total_b = 0;
    cerr = cudaMemGetInfo(&free_b, &total_b);
    if (cerr != cudaSuccess || free_b == 0 || total_b == 0) {
        fprintf(stderr, "cudaMemGetInfo failed: %s (free=%zu total=%zu)\n",
                cudaGetErrorString(cerr), free_b, total_b);
        return 2;
    }
    size_t target_b = (size_t)((double)free_b * frac);
    int max_chunks = (int)(target_b / CHUNK_BYTES);
    if (max_chunks < 1) max_chunks = 1;

    uint64_t **chunks = (uint64_t **)calloc((size_t)max_chunks, sizeof(uint64_t *));
    if (!chunks) {
        fprintf(stderr, "Host calloc failed for %d chunk pointers\n", max_chunks);
        return 2;
    }
    int nchunks = 0;
    for (int c = 0; c < max_chunks; ++c) {
        if (cudaMalloc(&chunks[c], CHUNK_BYTES) != cudaSuccess) break;
        nchunks++;
    }
    if (nchunks == 0) {
        fprintf(stderr, "Failed to allocate any 512 MiB chunk\n");
        free(chunks);
        return 2;
    }

    unsigned long long *d_errs = NULL;
    cerr = cudaMalloc(&d_errs, sizeof(unsigned long long));
    if (cerr != cudaSuccess) {
        fprintf(stderr, "cudaMalloc(d_errs) failed: %s\n", cudaGetErrorString(cerr));
        return 2;
    }
    cerr = cudaMemset(d_errs, 0, sizeof(unsigned long long));
    if (cerr != cudaSuccess) {
        fprintf(stderr, "cudaMemset(d_errs) failed: %s\n", cudaGetErrorString(cerr));
        return 2;
    }

    const uint64_t patterns[3] = {
        0x1122334455667788ULL,
        0xA5A55A5AF0F00F0FULL,
        0xDEADBEEFCAFEBABEULL,
    };
    size_t words_per_chunk = CHUNK_BYTES / sizeof(uint64_t);
    int grid = 4096, block = 256;

    for (int p = 0; p < passes; ++p) {
        uint64_t pat = patterns[p % 3];
        for (int c = 0; c < nchunks; ++c) {
            fill_pattern<<<grid, block>>>(chunks[c], words_per_chunk, pat, (uint64_t)c);
        }
        cudaError_t err = cudaDeviceSynchronize();
        if (err != cudaSuccess) {
            fprintf(stderr, "fill fault: %s\n", cudaGetErrorString(err));
            return 3;
        }
        for (int c = 0; c < nchunks; ++c) {
            check_pattern<<<grid, block>>>(chunks[c], words_per_chunk, pat, (uint64_t)c, d_errs);
        }
        err = cudaDeviceSynchronize();
        if (err != cudaSuccess) {
            fprintf(stderr, "check fault: %s\n", cudaGetErrorString(err));
            return 3;
        }
    }

    unsigned long long h_errs = 0;
    cerr = cudaMemcpy(&h_errs, d_errs, sizeof(unsigned long long), cudaMemcpyDeviceToHost);
    if (cerr != cudaSuccess) {
        fprintf(stderr, "cudaMemcpy(d_errs) failed: %s\n", cudaGetErrorString(cerr));
        return 3;
    }

    // CE H2D + D2H verification on a 64 MiB pinned buffer against first & last chunk (never silently skip!)
    size_t ce_bytes = 64ULL * 1024ULL * 1024ULL;
    size_t ce_words = ce_bytes / sizeof(uint64_t);
    uint64_t *h_src = NULL, *h_dst = NULL;
    unsigned long long ce_errs = 0;
    cerr = cudaMallocHost(&h_src, ce_bytes);
    if (cerr != cudaSuccess) {
        fprintf(stderr, "cudaMallocHost(h_src) failed: %s\n", cudaGetErrorString(cerr));
        return 3;
    }
    cerr = cudaMallocHost(&h_dst, ce_bytes);
    if (cerr != cudaSuccess) {
        cudaFreeHost(h_src);
        fprintf(stderr, "cudaMallocHost(h_dst) failed: %s\n", cudaGetErrorString(cerr));
        return 3;
    }
    for (size_t i = 0; i < ce_words; ++i) h_src[i] = 0xCAFEBABE12345678ULL ^ i;
    int test_ids[2] = {0, nchunks - 1};
    for (int t = 0; t < 2; ++t) {
        cerr = cudaMemcpy(chunks[test_ids[t]], h_src, ce_bytes, cudaMemcpyHostToDevice);
        if (cerr != cudaSuccess) {
            fprintf(stderr, "CE H2D cudaMemcpy failed on chunk %d: %s\n", test_ids[t], cudaGetErrorString(cerr));
            return 3;
        }
        cerr = cudaMemcpy(h_dst, chunks[test_ids[t]], ce_bytes, cudaMemcpyDeviceToHost);
        if (cerr != cudaSuccess) {
            fprintf(stderr, "CE D2H cudaMemcpy failed on chunk %d: %s\n", test_ids[t], cudaGetErrorString(cerr));
            return 3;
        }
        for (size_t i = 0; i < ce_words; ++i) {
            if (h_dst[i] != h_src[i]) ce_errs++;
        }
    }
    cudaFreeHost(h_src);
    cudaFreeHost(h_dst);

    for (int c = 0; c < nchunks; ++c) cudaFree(chunks[c]);
    cudaFree(d_errs);
    free(chunks);

    unsigned long long total_errs = h_errs + ce_errs;
    double tested_gib = ((double)nchunks * (double)CHUNK_BYTES) / (1024.0 * 1024.0 * 1024.0);
    printf("{\"gpu_index\": %d, \"bdf\": \"%s\", \"chunks\": %d, \"tested_gib\": %.2f, \"passes\": %d, "
           "\"sm_errors\": %llu, \"ce_errors\": %llu, \"errors\": %llu, \"passed\": %s}\n",
           dev, pci_bus_id, nchunks, tested_gib, passes, h_errs, ce_errs, total_errs,
           total_errs == 0 ? "true" : "false");
    return total_errs == 0 ? 0 : 1;
}
