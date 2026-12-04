/*
Copyright (c) 2026, PotR3288 <potr@r3288.com>

All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
	* Redistributions of source code must retain the above copyright
	  notice, this list of conditions and the following disclaimer.
	* Redistributions in binary form must reproduce the above copyright
	  notice, this list of conditions and the following disclaimer in the
	  documentation and/or other materials provided with the distribution.
	* Neither the name of the copyright holder nor the
	  names of its contributors may be used to endorse or promote products
	  derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/

// AVX-512F + VAES variant of hashAndFillAes1Rx4 (hard-AES path only).
//
// Derivation (clean-room, from the scalar reference in aes_hash.cpp only):
//
// The scalar hard-AES hashAndFillAes1Rx4<false> sweeps the scratchpad once
// (its `for i in 0..2` loop is prefetch bookkeeping — the pointer is never
// reset, so every 64-byte chunk is processed exactly once). Per chunk it
// performs, on four independent 128-bit lanes:
//
//   hash: enc, dec, enc, dec with the chunk's pre-overwrite 128-bit words
//   fill: dec, enc, dec, enc with the fixed AES_GEN_1R_KEY0..3 round keys,
//         then stores the four fill lanes over the chunk.
//
// With VAES, a single VAESENC/VAESDEC zmm instruction performs one AES round
// on four 128-bit lanes at once. The four hash lanes and the four fill lanes
// are therefore each packed into one zmm register:
//
//   hash = [h0, h1, h2, h3],  fill = [f0, f1, f2, f3]
//
// Because the enc/dec op pattern differs per lane (enc,dec,enc,dec for hash;
// dec,enc,dec,enc for fill), each chunk costs one VAESENC plus one VAESDEC per
// packed register, followed by a 128-bit-granular lane select
// (vpblendmq) that keeps the op each lane actually uses. Lanes whose result
// is discarded see the "wrong" op applied to their input; that value never
// escapes the select, so the visible state transition is bit-identical to
// the scalar semantics:
//
//   he = VAESENC(hash, chunk);  hd = VAESDEC(hash, chunk);
//   hash = select(he on lanes 0,2; hd on lanes 1,3);
//   fd = VAESDEC(fill, genKeys); fe = VAESENC(fill, genKeys);
//   fill = select(fd on lanes 0,2; fe on lanes 1,3);  // == chunk contents
//
// The fill round-key register genKeys = [key0, key1, key2, key3] works for
// both passes: the dec pass consumes key0/key2 on lanes 0/2 and the enc pass
// consumes key1/key3 on lanes 1/3; the other lanes are discarded by the
// select.
//
// Tuning constants below (unroll depth, prefetch distance) are derived from
// the scalar reference's structure and the ~5-cycle serial dependency chain
// per chunk (max(aesenc, aesdec) latency + select); they are deliberately
// conservative and independent of the scalar's own prefetch window.

#include "aes_hash_vaes512_z5.hpp"

#if defined(RANDOMX_VAES512) && (defined(__x86_64__) || defined(_M_X64))

#include <cstdint>
#include <cstdlib>
#include <immintrin.h>

#if defined(_MSC_VER)
#include <intrin.h>
#define RXV512_FORCE_INLINE __forceinline
#else
#include <cpuid.h>
#define RXV512_FORCE_INLINE inline __attribute__((always_inline))
#endif

// RandomX AES round constants (tevador, RandomX/src/aes_hash.cpp).
// Each macro lists the four 32-bit words of one 128-bit value in
// little-endian memory order, matching rx_set_int_vec_i128 usage there.
#define RXV512_AES_HASH_1R_STATE0 0xd7983aad, 0xcc82db47, 0x9fa856de, 0x92b52c0d
#define RXV512_AES_HASH_1R_STATE1 0xace78057, 0xf59e125a, 0x15c7b798, 0x338d996e
#define RXV512_AES_HASH_1R_STATE2 0xe8a07ce4, 0x5079506b, 0xae62c7d0, 0x6a770017
#define RXV512_AES_HASH_1R_STATE3 0x7e994948, 0x79a10005, 0x07ad828d, 0x630a240c

#define RXV512_AES_HASH_1R_XKEY0 0x06890201, 0x90dc56bf, 0x8b24949f, 0xf6fa8389
#define RXV512_AES_HASH_1R_XKEY1 0xed18f99b, 0xee1043c6, 0x51f4e03c, 0x61b263d1

#define RXV512_AES_GEN_1R_KEY0 0xb4f44917, 0xdbb5552b, 0x62716609, 0x6daca553
#define RXV512_AES_GEN_1R_KEY1 0x0da1dc4e, 0x1725d378, 0x846a710d, 0x6d7caf07
#define RXV512_AES_GEN_1R_KEY2 0x3e20e345, 0xf4c0794f, 0x9f947ec6, 0x3f1262f1
#define RXV512_AES_GEN_1R_KEY3 0x49169154, 0x16314c88, 0xb1ba317c, 0x6aef8135

// Wrapper so each 4-dword round-key/state macro expands into its own 16-dword
// _mm512_setr_epi32 invocation (same preprocessor technique as tevador's
// rx_set_int_vec_i128 in intrin_portable.h).
#define RXV512_SETR4(l0, l1, l2, l3) _mm512_setr_epi32(l0, l1, l2, l3)

namespace {

// Keep the enc result on 128-bit lanes 0 and 2, the dec result on lanes 1
// and 3: 64-bit lane mask 0b11001100 selects the *second* (dec) operand.
constexpr __mmask8 RXV512_BLEND_QWORDS = 0xCC;

// Per-chunk lookahead for _mm_prefetch(T0), in bytes. 4096 bytes = 64 cache
// lines / 64-byte chunks ahead of the sweep pointer, matching the working-set
// streaming behavior of the scalar reference without ever prefetching past
// the end of the scratchpad.
constexpr size_t RXV512_PREFETCH_DISTANCE = 4096;

// Inner-loop unroll depth. Four chunks per iteration keeps loop overhead off
// the ~5-cycle per-chunk serial hash/fill chains while staying within the
// 32 zmm register budget (8 live vector constants/states + addresses).
constexpr size_t RXV512_UNROLL = 4;

RXV512_FORCE_INLINE __m512i vaes512_hash_step(__m512i hash, __m512i block) {
	const __m512i he = _mm512_aesenc_epi128(hash, block);
	const __m512i hd = _mm512_aesdec_epi128(hash, block);
	// lanes 0,2 (enc) from he; lanes 1,3 (dec) from hd
	return _mm512_mask_blend_epi64(RXV512_BLEND_QWORDS, he, hd);
}

RXV512_FORCE_INLINE __m512i vaes512_fill_step(__m512i fill, __m512i genKeys) {
	const __m512i fd = _mm512_aesdec_epi128(fill, genKeys);
	const __m512i fe = _mm512_aesenc_epi128(fill, genKeys);
	// lanes 0,2 (dec) from fd; lanes 1,3 (enc) from fe
	return _mm512_mask_blend_epi64(RXV512_BLEND_QWORDS, fd, fe);
}

inline uint64_t vaes512_xgetbv0() {
#if defined(_MSC_VER)
	return (uint64_t)_xgetbv(0);
#else
	uint32_t lo, hi;
	__asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
	return ((uint64_t)hi << 32) | lo;
#endif
}

inline void vaes512_cpuid(uint32_t leaf, uint32_t subleaf, uint32_t out[4]) {
#if defined(_MSC_VER)
	__cpuidex((int*)out, (int)leaf, (int)subleaf);
#else
	if (__get_cpuid_count(leaf, subleaf, &out[0], &out[1], &out[2], &out[3]) == 0) {
		out[0] = out[1] = out[2] = out[3] = 0;
	}
#endif
}

// Capability + architecture evidence, evaluated once (see header for the
// rationale of each condition). Conservative-miss rule: any doubt -> scalar.
bool vaes512_detect() {
	// Debug kill-switch: RANDOMX_NO_VAES512=1 forces the scalar path.
	if (const char* knob = std::getenv("RANDOMX_NO_VAES512")) {
		if (knob[0] == '1' && knob[1] == '\0')
			return false;
	}

	uint32_t r[4];
	vaes512_cpuid(0, 0, r);
	// Vendor must be AuthenticAMD (family 0x1A evidence is AMD-specific).
	const uint32_t b = r[1], c = r[2], d = r[3];
	if (b != 0x68747541 || d != 0x69746e65 || c != 0x444d4163) // "AuthenticAMD"
		return false;

	vaes512_cpuid(1, 0, r);
	// Base + extended CPUID family: Zen5 is family 0x1A. Zen4 (family 0x19)
	// exposes AVX512F+VAES but its 512-bit datapath is double-pumped, where
	// this variant is expected to lose — never select it there.
	const uint32_t family = ((r[0] >> 20) & 0xff) + ((r[0] >> 8) & 0xf);
	if (family != 0x1A)
		return false;

	// CPUID.1:ECX bit 27: OSXSAVE (xgetbv available).
	if ((r[2] & (1u << 27)) == 0)
		return false;

	// XCR0 must have XMM, YMM, opmask and both upper-ZMM halves enabled, or
	// zmm use would fault despite the ISA bits being present.
	const uint64_t xcr0 = vaes512_xgetbv0();
	if ((xcr0 & 0xE6) != 0xE6)
		return false;

	vaes512_cpuid(7, 0, r);
	// CPUID.7.EBX bit 16: AVX512F.
	if ((r[1] & (1u << 16)) == 0)
		return false;
	// CPUID.7.ECX bit 9: VAES.
	if ((r[2] & (1u << 9)) == 0)
		return false;

	return true;
}

} // anonymous namespace

bool randomx_vaes512_available() {
	// Resolved once; this function is called millions of times per second on
	// the mining hot path. C++11 magic statics make the init thread-safe.
	static const bool available = vaes512_detect();
	return available;
}

void hashAndFillAes1Rx4_vaes512(void *scratchpad, size_t scratchpadSize, void *hash, void* fill_state) {
	// Packed states: hash = [h0,h1,h2,h3] (AES_HASH_1R_STATE0..3),
	// fill = [f0,f1,f2,f3] loaded from fill_state in lane order.
	__m512i hashState = RXV512_SETR4(
		RXV512_AES_HASH_1R_STATE0,
		RXV512_AES_HASH_1R_STATE1,
		RXV512_AES_HASH_1R_STATE2,
		RXV512_AES_HASH_1R_STATE3);

	const __m512i genKeys = RXV512_SETR4(
		RXV512_AES_GEN_1R_KEY0,
		RXV512_AES_GEN_1R_KEY1,
		RXV512_AES_GEN_1R_KEY2,
		RXV512_AES_GEN_1R_KEY3);

	__m512i fillState = _mm512_load_si512((const __m512i*)fill_state);

	const __m512i* ptr = (const __m512i*)scratchpad;
	const size_t chunks = scratchpadSize / 64;
	const __m512i* end = ptr + chunks;

	// Prefetch cursor, clamped so we never touch past the scratchpad.
	const char* prefetchPtr = (const char*)(ptr + RXV512_PREFETCH_DISTANCE / 64);
	const char* prefetchEnd = (const char*)end;
	if (prefetchPtr > prefetchEnd)
		prefetchPtr = prefetchEnd;

	// Main sweep: one chunk (64 bytes) per iteration, RXV512_UNROLL chunks
	// unrolled. Prefetching stops at the end of the scratchpad — the cursor
	// is clamped so no address past `end` is ever touched.
	while (ptr + RXV512_UNROLL <= end) {
		if (prefetchPtr + RXV512_UNROLL * 64 <= prefetchEnd) {
			for (size_t u = 0; u < RXV512_UNROLL; ++u)
				_mm_prefetch(prefetchPtr + u * 64, _MM_HINT_T0);
			prefetchPtr += RXV512_UNROLL * 64;
		}
		for (size_t u = 0; u < RXV512_UNROLL; ++u) {
			const __m512i block = _mm512_load_si512(ptr + u);
			hashState = vaes512_hash_step(hashState, block);
			fillState = vaes512_fill_step(fillState, genKeys);
			_mm512_store_si512((__m512i*)(ptr + u), fillState);
		}
		ptr += RXV512_UNROLL;
	}
	while (ptr < end) {
		const __m512i block = _mm512_load_si512(ptr);
		hashState = vaes512_hash_step(hashState, block);
		fillState = vaes512_fill_step(fillState, genKeys);
		_mm512_store_si512((__m512i*)ptr, fillState);
		if (prefetchPtr < prefetchEnd) {
			_mm_prefetch(prefetchPtr, _MM_HINT_T0);
			++prefetchPtr;
		}
		++ptr;
	}

	// Write the running fill state back (same lane order).
	_mm512_store_si512((__m512i*)fill_state, fillState);

	// Two extra diffusion rounds with AES_HASH_1R_XKEY0/1 (enc/dec/enc/dec
	// per lane, exactly as the scalar epilogue).
	const __m512i xkey0 = RXV512_SETR4(
		RXV512_AES_HASH_1R_XKEY0,
		RXV512_AES_HASH_1R_XKEY0,
		RXV512_AES_HASH_1R_XKEY0,
		RXV512_AES_HASH_1R_XKEY0);
	const __m512i xkey1 = RXV512_SETR4(
		RXV512_AES_HASH_1R_XKEY1,
		RXV512_AES_HASH_1R_XKEY1,
		RXV512_AES_HASH_1R_XKEY1,
		RXV512_AES_HASH_1R_XKEY1);

	hashState = vaes512_hash_step(hashState, xkey0);
	hashState = vaes512_hash_step(hashState, xkey1);

	// 64-byte hash output in lane order.
	_mm512_store_si512((__m512i*)hash, hashState);
}

#else
// Translation unit intentionally empty when the RANDOMX_VAES512 option is
// off or the target is not x86-64: no VAES codegen enters the build.
#endif
