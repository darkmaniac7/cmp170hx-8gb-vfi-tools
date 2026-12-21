// Standalone per-SM silicon health checker for GA100 / A100 / CMP 170HX (sm_80+).
// Sweeps every physical SM (%smid) and every warp subpartition (%warpid & 3) across:
//   1. Immediate Constant Cache (IMC) c[0][0x160..0x35C] (128 dwords) via MOV and IMAD vs indexed LDC vs global ref
//   2. Larger __constant__ cache bank (c[3], 4 KiB) via IMC and LDC
//   3. Per-SM Shared Memory (48 KiB) walking/checkerboard/address-unique patterns
//   4. Per-SM Register File pressure (32 live regs/thread across all 4 subpartitions)
//   5. Per-SM INT32, FP32, FP64, and FP16/BF16 Tensor Core (WMMA 16x16x16) bit-exact math
//
// Verifies 100% (SM, subpartition) coverage independently for all 3 kernels.
//
// Build: nvcc -O3 -arch=sm_80 -o sm_health_check sm_health_check.cu
// Run:   ./sm_health_check [--gpu N | --all] [--iters N] [--json] [--self-test]

#include <cuda_bf16.h>
#include <cuda_fp16.h>
#include <cuda_runtime.h>
#include <mma.h>

#include <chrono>
#include <cinttypes>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <tuple>
#include <vector>

using namespace nvcuda;

static constexpr int PARAM_WORDS = 128;  // 512 bytes: c[0][0x160 .. 0x35C] on sm_80
static constexpr int CBANK_WORDS = 1024; // 4 KiB constant bank
static constexpr int MAX_SMS = 256;
static constexpr int MAX_FAULTS = 128;

struct ParamBank {
    uint32_t w[PARAM_WORDS];
};

enum TestKind : uint32_t {
    TEST_IMC_MOV = 1,
    TEST_IMC_IMAD = 2,
    TEST_LDC_PARAM = 3,
    TEST_CBANK_IMC = 4,
    TEST_CBANK_LDC = 5,
    TEST_SMEM = 6,
    TEST_REGFILE = 7,
    TEST_INT32_ALU = 8,
    TEST_FP32_FMA = 9,
    TEST_FP64_FMA = 10,
    TEST_WMMA_FP16 = 11,
    TEST_WMMA_BF16 = 12,
};

struct FaultRecord {
    uint32_t test_kind;
    uint32_t smid;
    uint32_t warpid;
    uint32_t subp;
    uint32_t lane;
    uint32_t pattern_id;
    uint32_t slot_or_off;
    uint32_t expected;
    uint32_t got;
    uint32_t aux_ldc;
};

struct FaultLog {
    uint32_t total_faults;
    uint32_t sm_subp_mask[3][MAX_SMS]; // [0]=imc_param, [1]=cbank, [2]=compute_smem
    FaultRecord records[MAX_FAULTS];
};

__constant__ uint32_t g_cbank[CBANK_WORDS];

__device__ __forceinline__ uint32_t get_smid() {
    uint32_t r;
    asm volatile("mov.u32 %0, %%smid;" : "=r"(r));
    return r;
}

__device__ __forceinline__ uint32_t get_warpid() {
    uint32_t r;
    asm volatile("mov.u32 %0, %%warpid;" : "=r"(r));
    return r;
}

__device__ __forceinline__ uint32_t get_laneid() {
    uint32_t r;
    asm volatile("mov.u32 %0, %%laneid;" : "=r"(r));
    return r;
}

__device__ __forceinline__ void record_fault(
    FaultLog* log,
    uint32_t test_kind,
    uint32_t smid,
    uint32_t warpid,
    uint32_t lane,
    uint32_t pattern_id,
    uint32_t slot_or_off,
    uint32_t expected,
    uint32_t got,
    uint32_t aux_ldc
) {
    uint32_t idx = atomicAdd(&log->total_faults, 1u);
    if (idx < MAX_FAULTS) {
        log->records[idx] = FaultRecord{
            test_kind, smid, warpid, (warpid & 3u), lane,
            pattern_id, slot_or_off, expected, got, aux_ldc
        };
    }
}

__device__ __forceinline__ uint32_t barrier_u32(uint32_t v) {
    asm volatile("" : "+r"(v));
    return v;
}

// Kernel 1: Sweeps all 128 kernel parameter slots c[0][0x160..0x35C] using:
//   - Immediate constant MOV (p.w[k] with compile-time constant index k)
//   - Immediate constant IMAD (runtime_mult * p.w[k] + runtime_add)
//   - Indexed LDC (p.w[runtime_idx])
//   - Global memory reference ref_w[k]
// ParamBank p is the first argument so p.w[0] lands at c[0][0x160] and p.w[6] at c[0][0x178].
__global__ __launch_bounds__(512, 2)
void kernel_imc_param_sweep(
    const ParamBank p,
    const uint32_t* __restrict__ ref_w,
    const uint32_t* __restrict__ runtime_cfg, // [0]=mult(5), [1]=add(0), [2]=zero(0), [3]=pattern_id, [4]=inject_fault
    FaultLog* __restrict__ log
) {
    const uint32_t smid = get_smid();
    const uint32_t warpid = get_warpid();
    const uint32_t lane = get_laneid();
    const uint32_t subp = warpid & 3u;
    if (lane == 0 && smid < MAX_SMS) {
        atomicOr(&log->sm_subp_mask[0][smid], 1u << subp);
    }

    const uint32_t mult = runtime_cfg[0];
    const uint32_t addv = runtime_cfg[1];
    const uint32_t rzero = runtime_cfg[2];
    const uint32_t pat_id = runtime_cfg[3];
    const uint32_t inject = runtime_cfg[4];

    #pragma unroll
    for (int k = 0; k < PARAM_WORDS; ++k) {
        uint32_t v_imc = p.w[k];
        asm volatile("" : "+r"(v_imc));

        uint32_t v_imad = mult * p.w[k] + addv;
        asm volatile("" : "+r"(v_imad));

        uint32_t dyn_idx = (static_cast<uint32_t>(k) + rzero) & (PARAM_WORDS - 1u);
        uint32_t v_ldc = p.w[dyn_idx];
        asm volatile("" : "+r"(v_ldc));

        if (inject && smid == 0 && subp == 2 && k == 6) {
            v_imc |= 0x80u;
            v_imad = mult * (p.w[k] | 0x80u) + addv;
        }

        const uint32_t exp = ref_w[k];
        const uint32_t exp_imad = mult * exp + addv;
        const uint32_t c_off = 0x160u + static_cast<uint32_t>(k) * 4u;

        if (v_imc != exp) {
            record_fault(log, TEST_IMC_MOV, smid, warpid, lane, pat_id, c_off, exp, v_imc, v_ldc);
        }
        if (v_imad != exp_imad) {
            record_fault(log, TEST_IMC_IMAD, smid, warpid, lane, pat_id, c_off, exp_imad, v_imad, v_ldc);
        }
        if (v_ldc != exp) {
            record_fault(log, TEST_LDC_PARAM, smid, warpid, lane, pat_id, c_off, exp, v_ldc, v_imc);
        }
    }
}

// Kernel 2: 4 KiB __constant__ bank sweep (both compile-time immediate offsets and indexed LDC)
__global__ __launch_bounds__(512, 2)
void kernel_cbank_sweep(
    const uint32_t* __restrict__ ref_c,
    const uint32_t* __restrict__ runtime_cfg, // [0]=mult(5), [1]=zero(0), [2]=pattern_id
    FaultLog* __restrict__ log
) {
    const uint32_t smid = get_smid();
    const uint32_t warpid = get_warpid();
    const uint32_t lane = get_laneid();
    const uint32_t subp = warpid & 3u;
    if (lane == 0 && smid < MAX_SMS) {
        atomicOr(&log->sm_subp_mask[1][smid], 1u << subp);
    }

    const uint32_t mult = runtime_cfg[0];
    const uint32_t rzero = runtime_cfg[1];
    const uint32_t pat_id = runtime_cfg[2];

    #pragma unroll
    for (int j = 0; j < 64; ++j) {
        const int idx = j * 16;
        uint32_t v_imc = g_cbank[idx];
        asm volatile("" : "+r"(v_imc));
        uint32_t v_imad = mult * g_cbank[idx];
        asm volatile("" : "+r"(v_imad));
        const uint32_t exp = ref_c[idx];
        if (v_imc != exp || v_imad != mult * exp) {
            record_fault(log, TEST_CBANK_IMC, smid, warpid, lane, pat_id,
                         static_cast<uint32_t>(idx * 4), exp, v_imc, v_imad);
        }
    }

    for (uint32_t i = lane; i < CBANK_WORDS; i += 32u) {
        uint32_t di = (i + rzero) & (CBANK_WORDS - 1u);
        uint32_t v_ldc = g_cbank[di];
        asm volatile("" : "+r"(v_ldc));
        const uint32_t exp = ref_c[i];
        if (v_ldc != exp) {
            record_fault(log, TEST_CBANK_LDC, smid, warpid, lane, pat_id,
                         i * 4u, exp, v_ldc, 0u);
        }
    }
}

// Kernel 3: Per-SM Shared Memory (48 KiB) + Register File + INT32/FP32/FP64 + WMMA FP16/BF16 Tensor Core check
__global__ __launch_bounds__(512, 1)
void kernel_sm_compute_and_smem(
    const uint32_t* __restrict__ runtime_cfg, // [0]=iter_seed, [1]=expected_int32, [2]=expected_fp32_bits, [3]=exp_fp64_lo, [4]=exp_fp64_hi
    FaultLog* __restrict__ log
) {
    __shared__ uint32_t smem[12288]; // 48 KiB per block = 48 KiB per SM

    const uint32_t smid = get_smid();
    const uint32_t warpid = get_warpid();
    const uint32_t lane = get_laneid();
    const uint32_t subp = warpid & 3u;
    const uint32_t tid = threadIdx.x;
    const uint32_t seed = runtime_cfg[0];

    if (lane == 0 && smid < MAX_SMS) {
        atomicOr(&log->sm_subp_mask[2][smid], 1u << subp);
    }

    // 1. Shared memory 48 KiB sweep across 5 patterns (0, ~0, 0x55555555, 0xAAAAAAAA, address-unique)
    const uint32_t sm_pats[4] = {0x00000000u, 0xFFFFFFFFu, 0x55555555u, 0xAAAAAAAAu};
    for (int p = 0; p < 5; ++p) {
        for (uint32_t i = tid; i < 12288u; i += blockDim.x) {
            uint32_t val = (p < 4) ? sm_pats[p] : ((i * 0x9E3779B9u) ^ seed ^ (i << 16));
            smem[i] = val;
        }
        __syncthreads();
        for (uint32_t i = tid; i < 12288u; i += blockDim.x) {
            uint32_t exp = (p < 4) ? sm_pats[p] : ((i * 0x9E3779B9u) ^ seed ^ (i << 16));
            uint32_t got = smem[i];
            if (got != exp) {
                record_fault(log, TEST_SMEM, smid, warpid, lane, static_cast<uint32_t>(p), i * 4u, exp, got, 0u);
            }
        }
        __syncthreads();
    }

    // 2. Register file integrity (32 live 32-bit registers per thread across all 4 subpartitions)
    {
        uint32_t regs[32];
        const uint32_t rf_pats[4] = {0x00000000u, 0xFFFFFFFFu, 0x55555555u, 0xAAAAAAAAu};
        for (int p = 0; p < 4; ++p) {
            uint32_t base = barrier_u32(rf_pats[p]);
            #pragma unroll
            for (int r = 0; r < 32; ++r) {
                regs[r] = barrier_u32(base ^ (static_cast<uint32_t>(r) * 0x01010101u) ^ (lane << 24));
            }
            __syncwarp();
            #pragma unroll
            for (int r = 0; r < 32; ++r) {
                uint32_t exp = base ^ (static_cast<uint32_t>(r) * 0x01010101u) ^ (lane << 24);
                if (regs[r] != exp) {
                    record_fault(log, TEST_REGFILE, smid, warpid, lane, static_cast<uint32_t>(p),
                                 static_cast<uint32_t>(r), exp, regs[r], 0u);
                }
            }
        }
    }

    // 3. INT32 ALU + IMAD + bitops chain (bit-exact vs CPU reference)
    {
        uint32_t a = barrier_u32(0x13579BDFu ^ seed);
        uint32_t b = barrier_u32(0x2468ACE1u + seed);
        for (int i = 0; i < 64; ++i) {
            a = a * 1664525u + 1013904223u;
            b = (b ^ (a >> 7)) * 2246822519u + (a << 3);
            a ^= __popc(b);
        }
        const uint32_t got = a ^ b;
        const uint32_t exp = runtime_cfg[1];
        if (got != exp) {
            record_fault(log, TEST_INT32_ALU, smid, warpid, lane, seed, 0u, exp, got, 0u);
        }
    }

    // 4. FP32 FMA deterministic chain (exact IEEE-754 bits vs CPU fmaf)
    {
        float x = __int_as_float(static_cast<int>(barrier_u32(0x3F9E3779u)));
        float y = __int_as_float(static_cast<int>(barrier_u32(0x3F3504F3u)));
        float acc = __int_as_float(static_cast<int>(barrier_u32(0x3F800000u)));
        for (int i = 0; i < 64; ++i) {
            acc = fmaf(acc, y, x);
            x = fmaf(x, 0.5f, 0.25f);
        }
        const uint32_t got = static_cast<uint32_t>(__float_as_int(acc));
        const uint32_t exp = runtime_cfg[2];
        if (got != exp) {
            record_fault(log, TEST_FP32_FMA, smid, warpid, lane, seed, 0u, exp, got, 0u);
        }
    }

    // 5. FP64 FMA deterministic chain (verifies unlocked DP units on every SM & subpartition)
    {
        double xd = 1.234567890123456;
        double yd = 0.7071067811865476;
        double accd = 1.0 + static_cast<double>(barrier_u32(0u));
        for (int i = 0; i < 64; ++i) {
            accd = fma(accd, yd, xd);
            xd = fma(xd, 0.5, 0.25);
        }
        const uint64_t got64 = static_cast<uint64_t>(__double_as_longlong(accd));
        const uint64_t exp64 = (static_cast<uint64_t>(runtime_cfg[4]) << 32) | runtime_cfg[3];
        if (got64 != exp64) {
            record_fault(log, TEST_FP64_FMA, smid, warpid, lane, seed, 0u,
                         static_cast<uint32_t>(exp64 & 0xFFFFFFFFu),
                         static_cast<uint32_t>(got64 & 0xFFFFFFFFu),
                         static_cast<uint32_t>(got64 >> 32));
        }
    }

    // 6. Tensor Core WMMA 16x16x16 (FP16 and BF16 -> FP32) on EVERY warp (all 4 subpartitions)
    // Exact integer inputs: A[r,k] = (r+k)&3, B[k,c] = ((k*3+c)&3)-1
    {
        const uint32_t w_in_blk = tid >> 5;
        uint8_t* wbase = reinterpret_cast<uint8_t*>(smem) + w_in_blk * 2048u;
        half* a16 = reinterpret_cast<half*>(wbase);
        half* b16 = reinterpret_cast<half*>(wbase + 512u);
        float* c32 = reinterpret_cast<float*>(wbase + 1024u);

        for (int idx = lane; idx < 256; idx += 32) {
            int r = idx >> 4;
            int c = idx & 15;
            a16[idx] = __float2half(static_cast<float>((r + c) & 3));
            b16[idx] = __float2half(static_cast<float>(((r * 3 + c) & 3) - 1));
        }
        __syncwarp();
        wmma::fragment<wmma::matrix_a, 16, 16, 16, half, wmma::row_major> fa;
        wmma::fragment<wmma::matrix_b, 16, 16, 16, half, wmma::row_major> fb;
        wmma::fragment<wmma::accumulator, 16, 16, 16, float> fc;
        wmma::fill_fragment(fc, 0.0f);
        wmma::load_matrix_sync(fa, a16, 16);
        wmma::load_matrix_sync(fb, b16, 16);
        wmma::mma_sync(fc, fa, fb, fc);
        wmma::store_matrix_sync(c32, fc, 16, wmma::mem_row_major);
        __syncwarp();

        for (int idx = lane; idx < 256; idx += 32) {
            int r = idx >> 4;
            int col = idx & 15;
            int exact = 0;
            for (int k = 0; k < 16; ++k) {
                int av = (r + k) & 3;
                int bv = ((k * 3 + col) & 3) - 1;
                exact += av * bv;
            }
            float got = c32[idx];
            if (got != static_cast<float>(exact)) {
                record_fault(log, TEST_WMMA_FP16, smid, warpid, lane, seed, static_cast<uint32_t>(idx),
                             static_cast<uint32_t>(__float_as_int(static_cast<float>(exact))),
                             static_cast<uint32_t>(__float_as_int(got)), 0u);
            }
        }
        __syncwarp();

        __nv_bfloat16* abf = reinterpret_cast<__nv_bfloat16*>(wbase);
        __nv_bfloat16* bbf = reinterpret_cast<__nv_bfloat16*>(wbase + 512u);
        for (int idx = lane; idx < 256; idx += 32) {
            int r = idx >> 4;
            int c = idx & 15;
            abf[idx] = __float2bfloat16(static_cast<float>((r + c) & 3));
            bbf[idx] = __float2bfloat16(static_cast<float>(((r * 3 + c) & 3) - 1));
        }
        __syncwarp();
        wmma::fragment<wmma::matrix_a, 16, 16, 16, __nv_bfloat16, wmma::row_major> fba;
        wmma::fragment<wmma::matrix_b, 16, 16, 16, __nv_bfloat16, wmma::row_major> fbb;
        wmma::fill_fragment(fc, 0.0f);
        wmma::load_matrix_sync(fba, abf, 16);
        wmma::load_matrix_sync(fbb, bbf, 16);
        wmma::mma_sync(fc, fba, fbb, fc);
        wmma::store_matrix_sync(c32, fc, 16, wmma::mem_row_major);
        __syncwarp();

        for (int idx = lane; idx < 256; idx += 32) {
            int r = idx >> 4;
            int col = idx & 15;
            int exact = 0;
            for (int k = 0; k < 16; ++k) {
                int av = (r + k) & 3;
                int bv = ((k * 3 + col) & 3) - 1;
                exact += av * bv;
            }
            float got = c32[idx];
            if (got != static_cast<float>(exact)) {
                record_fault(log, TEST_WMMA_BF16, smid, warpid, lane, seed, static_cast<uint32_t>(idx),
                             static_cast<uint32_t>(__float_as_int(static_cast<float>(exact))),
                             static_cast<uint32_t>(__float_as_int(got)), 0u);
            }
        }
    }
}

static const char* test_kind_name(uint32_t k) {
    switch (k) {
        case TEST_IMC_MOV: return "IMC_MOV_c0";
        case TEST_IMC_IMAD: return "IMC_IMAD_c0";
        case TEST_LDC_PARAM: return "LDC_c0";
        case TEST_CBANK_IMC: return "CBANK_IMC_c3";
        case TEST_CBANK_LDC: return "CBANK_LDC_c3";
        case TEST_SMEM: return "SMEM_48K";
        case TEST_REGFILE: return "REGFILE";
        case TEST_INT32_ALU: return "INT32_ALU";
        case TEST_FP32_FMA: return "FP32_FMA";
        case TEST_FP64_FMA: return "FP64_FMA";
        case TEST_WMMA_FP16: return "WMMA_FP16";
        case TEST_WMMA_BF16: return "WMMA_BF16";
        default: return "UNKNOWN";
    }
}

static uint32_t cpu_int32_ref(uint32_t seed) {
    uint32_t a = 0x13579BDFu ^ seed;
    uint32_t b = 0x2468ACE1u + seed;
    for (int i = 0; i < 64; ++i) {
        a = a * 1664525u + 1013904223u;
        b = (b ^ (a >> 7)) * 2246822519u + (a << 3);
        a ^= static_cast<uint32_t>(__builtin_popcount(b));
    }
    return a ^ b;
}

static uint32_t cpu_fp32_ref_bits() {
    uint32_t xi = 0x3F9E3779u, yi = 0x3F3504F3u, ai = 0x3F800000u;
    float x, y, acc;
    std::memcpy(&x, &xi, 4);
    std::memcpy(&y, &yi, 4);
    std::memcpy(&acc, &ai, 4);
    for (int i = 0; i < 64; ++i) {
        acc = std::fmaf(acc, y, x);
        x = std::fmaf(x, 0.5f, 0.25f);
    }
    uint32_t out;
    std::memcpy(&out, &acc, 4);
    return out;
}

static uint64_t cpu_fp64_ref_bits() {
    double x = 1.234567890123456;
    double y = 0.7071067811865476;
    double acc = 1.0;
    for (int i = 0; i < 64; ++i) {
        acc = std::fma(acc, y, x);
        x = std::fma(x, 0.5, 0.25);
    }
    uint64_t out;
    std::memcpy(&out, &acc, 8);
    return out;
}

static void fill_pattern(uint32_t* dst, int n, int pat_id) {
    if (pat_id == 0) {
        for (int i = 0; i < n; ++i) dst[i] = 0x00000000u;
    } else if (pat_id == 1) {
        for (int i = 0; i < n; ++i) dst[i] = 0xFFFFFFFFu;
    } else if (pat_id == 2) {
        for (int i = 0; i < n; ++i) dst[i] = 0x55555555u;
    } else if (pat_id == 3) {
        for (int i = 0; i < n; ++i) dst[i] = 0xAAAAAAAAu;
    } else if (pat_id == 4) {
        for (int i = 0; i < n; ++i) dst[i] = 0x0F0F0F0Fu;
    } else if (pat_id == 5) {
        for (int i = 0; i < n; ++i) dst[i] = 0xF0F0F0F0u;
    } else if (pat_id == 6) {
        for (int i = 0; i < n; ++i) dst[i] = 0x00FF00FFu;
    } else if (pat_id == 7) {
        for (int i = 0; i < n; ++i) dst[i] = 0xFF00FF00u;
    } else if (pat_id >= 8 && pat_id < 40) {
        uint32_t bit = 1u << (pat_id - 8);
        for (int i = 0; i < n; ++i) dst[i] = bit;
    } else if (pat_id >= 40 && pat_id < 72) {
        uint32_t bit = ~(1u << (pat_id - 40));
        for (int i = 0; i < n; ++i) dst[i] = bit;
    } else {
        uint32_t s = static_cast<uint32_t>(pat_id) * 0x9E3779B9u + 0xA5A55A5Au;
        for (int i = 0; i < n; ++i) {
            s = s * 1664525u + 1013904223u;
            dst[i] = s ^ (static_cast<uint32_t>(i) << 24);
        }
    }
}

#define CUDA_OK(call) do { \
    cudaError_t _e = (call); \
    if (_e != cudaSuccess) { \
        fprintf(stderr, "CUDA error at %s:%d: %s\n", __FILE__, __LINE__, cudaGetErrorString(_e)); \
        return 2; \
    } \
} while (0)

struct GpuResult {
    int dev;
    std::string name;
    std::string bdf;
    int num_sms;
    int cov_sms[3];
    int cov_subps[3];
    uint32_t total_faults;
    double elapsed_ms;
    std::vector<FaultRecord> faults;
};

static int run_gpu(int dev, int iters, bool inject_fault, GpuResult& out) {
    CUDA_OK(cudaSetDevice(dev));
    cudaDeviceProp prop{};
    CUDA_OK(cudaGetDeviceProperties(&prop, dev));
    char bdf_buf[64] = {0};
    if (cudaDeviceGetPCIBusId(bdf_buf, sizeof(bdf_buf), dev) != cudaSuccess || !bdf_buf[0]) {
        if ((unsigned int)prop.pciDomainID > 0xFFFFu) {
            snprintf(bdf_buf, sizeof(bdf_buf), "%08x:%02x:%02x.0",
                     (unsigned int)prop.pciDomainID, prop.pciBusID, prop.pciDeviceID);
        } else {
            snprintf(bdf_buf, sizeof(bdf_buf), "%04x:%02x:%02x.0",
                     (unsigned int)prop.pciDomainID, prop.pciBusID, prop.pciDeviceID);
        }
    }

    out.dev = dev;
    out.name = prop.name;
    out.bdf = bdf_buf;
    out.num_sms = prop.multiProcessorCount;

    const auto t0 = std::chrono::steady_clock::now();

    FaultLog* d_log = nullptr;
    uint32_t* d_ref_p = nullptr;
    uint32_t* d_ref_c = nullptr;
    uint32_t* d_cfg = nullptr;
    CUDA_OK(cudaMalloc(&d_log, sizeof(FaultLog)));
    CUDA_OK(cudaMalloc(&d_ref_p, PARAM_WORDS * sizeof(uint32_t)));
    CUDA_OK(cudaMalloc(&d_ref_c, CBANK_WORDS * sizeof(uint32_t)));
    CUDA_OK(cudaMalloc(&d_cfg, 8 * sizeof(uint32_t)));
    CUDA_OK(cudaMemset(d_log, 0, sizeof(FaultLog)));

    const int blocks = prop.multiProcessorCount * 8;
    const int threads = 512;

    const int n_param_pats = 74;
    for (int it = 0; it < iters; ++it) {
        for (int pat = 0; pat < n_param_pats; ++pat) {
            ParamBank pb{};
            fill_pattern(pb.w, PARAM_WORDS, pat);
            uint32_t h_cfg[8] = {
                5u, 0u, 0u, static_cast<uint32_t>(pat),
                (inject_fault && it == 0 && pat == 0) ? 1u : 0u, 0u, 0u, 0u
            };
            CUDA_OK(cudaMemcpy(d_ref_p, pb.w, sizeof(pb.w), cudaMemcpyHostToDevice));
            CUDA_OK(cudaMemcpy(d_cfg, h_cfg, sizeof(h_cfg), cudaMemcpyHostToDevice));
            kernel_imc_param_sweep<<<blocks, threads>>>(pb, d_ref_p, d_cfg, d_log);
        }
        CUDA_OK(cudaDeviceSynchronize());

        const int cbank_pats[6] = {0, 1, 2, 3, 72, 73};
        std::vector<uint32_t> h_cb(CBANK_WORDS);
        for (int cp : cbank_pats) {
            fill_pattern(h_cb.data(), CBANK_WORDS, cp);
            uint32_t h_cfg[8] = {5u, 0u, static_cast<uint32_t>(cp), 0u, 0u, 0u, 0u, 0u};
            CUDA_OK(cudaMemcpyToSymbol(g_cbank, h_cb.data(), CBANK_WORDS * sizeof(uint32_t)));
            CUDA_OK(cudaMemcpy(d_ref_c, h_cb.data(), CBANK_WORDS * sizeof(uint32_t), cudaMemcpyHostToDevice));
            CUDA_OK(cudaMemcpy(d_cfg, h_cfg, sizeof(h_cfg), cudaMemcpyHostToDevice));
            kernel_cbank_sweep<<<blocks, threads>>>(d_ref_c, d_cfg, d_log);
        }
        CUDA_OK(cudaDeviceSynchronize());

        const uint32_t seed = static_cast<uint32_t>(0x12340000u + it * 97u);
        const uint32_t exp_i32 = cpu_int32_ref(seed);
        const uint32_t exp_f32 = cpu_fp32_ref_bits();
        const uint64_t exp_f64 = cpu_fp64_ref_bits();
        uint32_t h_cfg[8] = {
            seed, exp_i32, exp_f32,
            static_cast<uint32_t>(exp_f64 & 0xFFFFFFFFu),
            static_cast<uint32_t>(exp_f64 >> 32), 0u, 0u, 0u
        };
        CUDA_OK(cudaMemcpy(d_cfg, h_cfg, sizeof(h_cfg), cudaMemcpyHostToDevice));
        kernel_sm_compute_and_smem<<<prop.multiProcessorCount * 4, threads>>>(d_cfg, d_log);
        CUDA_OK(cudaDeviceSynchronize());
    }

    FaultLog h_log{};
    CUDA_OK(cudaMemcpy(&h_log, d_log, sizeof(FaultLog), cudaMemcpyDeviceToHost));

    CUDA_OK(cudaFree(d_cfg));
    CUDA_OK(cudaFree(d_ref_c));
    CUDA_OK(cudaFree(d_ref_p));
    CUDA_OK(cudaFree(d_log));

    const auto t1 = std::chrono::steady_clock::now();
    out.elapsed_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    out.total_faults = h_log.total_faults;

    for (int k = 0; k < 3; ++k) {
        int cs = 0, cp = 0;
        for (int s = 0; s < prop.multiProcessorCount && s < MAX_SMS; ++s) {
            uint32_t m = h_log.sm_subp_mask[k][s] & 0xFu;
            if (m == 0xFu) cs++;
            cp += __builtin_popcount(m);
        }
        out.cov_sms[k] = cs;
        out.cov_subps[k] = cp;
    }

    const uint32_t nrec = (h_log.total_faults < MAX_FAULTS) ? h_log.total_faults : MAX_FAULTS;
    out.faults.assign(h_log.records, h_log.records + nrec);
    return 0;
}

int main(int argc, char** argv) {
    int target_gpu = -1;
    int iters = 3;
    bool json_out = false;
    bool self_test = false;

    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--gpu") && i + 1 < argc) {
            target_gpu = atoi(argv[++i]);
        } else if (!strcmp(argv[i], "--all")) {
            target_gpu = -1;
        } else if (!strcmp(argv[i], "--iters") && i + 1 < argc) {
            iters = atoi(argv[++i]);
            if (iters < 1) iters = 1;
        } else if (!strcmp(argv[i], "--json")) {
            json_out = true;
        } else if (!strcmp(argv[i], "--self-test")) {
            self_test = true;
        } else {
            fprintf(stderr, "Usage: %s [--gpu N | --all] [--iters N] [--json] [--self-test]\n", argv[0]);
            return 2;
        }
    }

    int count = 0;
    CUDA_OK(cudaGetDeviceCount(&count));
    if (count <= 0) {
        fprintf(stderr, "No CUDA GPUs found.\n");
        return 2;
    }

    std::vector<int> devs;
    if (target_gpu >= 0) {
        if (target_gpu >= count) {
            fprintf(stderr, "GPU %d out of range (found %d)\n", target_gpu, count);
            return 2;
        }
        devs.push_back(target_gpu);
    } else {
        for (int d = 0; d < count; ++d) devs.push_back(d);
    }

    std::vector<GpuResult> results;
    bool any_fail = false;
    for (int d : devs) {
        GpuResult r{};
        int rc = run_gpu(d, iters, self_test && d == devs[0], r);
        if (rc != 0) return rc;
        bool full_cov = (r.cov_sms[0] == r.num_sms && r.cov_sms[1] == r.num_sms && r.cov_sms[2] == r.num_sms);
        if (r.total_faults > 0 || !full_cov) any_fail = true;
        results.push_back(std::move(r));
    }

    if (json_out) {
        printf("{\"iters\":%d,\"self_test\":%s,\"gpus\":[", iters, self_test ? "true" : "false");
        for (size_t i = 0; i < results.size(); ++i) {
            const auto& r = results[i];
            bool full_cov = (r.cov_sms[0] == r.num_sms && r.cov_sms[1] == r.num_sms && r.cov_sms[2] == r.num_sms);
            if (i) printf(",");
            printf("{\"gpu\":%d,\"bdf\":\"%s\",\"name\":\"%s\",\"sms\":%d,"
                   "\"coverage\":{\"imc_sms\":%d,\"cbank_sms\":%d,\"compute_sms\":%d,"
                   "\"imc_subps\":%d,\"cbank_subps\":%d,\"compute_subps\":%d,\"expected_subps\":%d},"
                   "\"faults\":%u,\"elapsed_ms\":%.1f,\"pass\":%s,\"records\":[",
                   r.dev, r.bdf.c_str(), r.name.c_str(), r.num_sms,
                   r.cov_sms[0], r.cov_sms[1], r.cov_sms[2],
                   r.cov_subps[0], r.cov_subps[1], r.cov_subps[2], r.num_sms * 4,
                   r.total_faults, r.elapsed_ms,
                   (r.total_faults == 0 && full_cov) ? "true" : "false");
            for (size_t j = 0; j < r.faults.size(); ++j) {
                const auto& f = r.faults[j];
                if (j) printf(",");
                printf("{\"test\":\"%s\",\"sm\":%u,\"warp\":%u,\"subp\":%u,\"lane\":%u,"
                       "\"pat\":%u,\"off\":\"0x%x\",\"expected\":\"0x%08x\",\"got\":\"0x%08x\","
                       "\"xor\":\"0x%08x\",\"aux\":\"0x%08x\"}",
                       test_kind_name(f.test_kind), f.smid, f.warpid, f.subp, f.lane,
                       f.pattern_id, f.slot_or_off, f.expected, f.got, f.expected ^ f.got, f.aux_ldc);
            }
            printf("]}");
        }
        printf("]}\n");
    } else {
        for (const auto& r : results) {
            bool full_cov = (r.cov_sms[0] == r.num_sms && r.cov_sms[1] == r.num_sms && r.cov_sms[2] == r.num_sms);
            bool ok = (r.total_faults == 0 && full_cov);
            printf("GPU %d (%s | %s): %s | SMs=%d/%d (imc=%d cbank=%d compute=%d subps=%d/%d/%d of %d) | faults=%u | %.1f ms\n",
                   r.dev, r.bdf.c_str(), r.name.c_str(),
                   ok ? "PASS" : "FAIL",
                   r.cov_sms[0], r.num_sms,
                   r.cov_sms[0], r.cov_sms[1], r.cov_sms[2],
                   r.cov_subps[0], r.cov_subps[1], r.cov_subps[2], r.num_sms * 4,
                   r.total_faults, r.elapsed_ms);
            if (!r.faults.empty()) {
                using Key = std::tuple<uint32_t, uint32_t, uint32_t, uint32_t, uint32_t>;
                std::map<Key, std::pair<uint32_t, FaultRecord>> groups;
                for (const auto& f : r.faults) {
                    Key k{f.test_kind, f.smid, f.subp, f.slot_or_off, f.expected ^ f.got};
                    auto it = groups.find(k);
                    if (it == groups.end()) {
                        groups.emplace(k, std::make_pair(1u, f));
                    } else {
                        it->second.first++;
                    }
                }
                for (const auto& kv : groups) {
                    const auto& f = kv.second.second;
                    printf("  FAULT %-13s SM=%3u subp=%u off=0x%03x exp=0x%08x got=0x%08x xor=0x%08x aux=0x%08x (sampled=%u)\n",
                           test_kind_name(f.test_kind), f.smid, f.subp, f.slot_or_off,
                           f.expected, f.got, f.expected ^ f.got, f.aux_ldc, kv.second.first);
                }
            }
        }
    }

    if (self_test) {
        return (results[0].total_faults > 0) ? 0 : 1;
    }
    return any_fail ? 1 : 0;
}
