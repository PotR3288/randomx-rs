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

#pragma once

#include <cstddef>

// Available when the fork is built with the RANDOMX_VAES512 CMake option on
// an x86-64 target (see RandomX/CMakeLists.txt).
#if defined(RANDOMX_VAES512) && (defined(__x86_64__) || defined(_M_X64))

// One-time cached runtime gate: selects the AVX-512/VAES hashAndFillAes1Rx4
// variant only on AuthenticAMD family 0x1A (Zen5) parts that expose
// AVX512F+VAES with OS support for 512-bit registers. Never selects the
// vector path on any other CPU. The env var RANDOMX_NO_VAES512=1 is a debug
// kill-switch that forces the scalar path (checked once, at gate init).
bool randomx_vaes512_available();

// AVX-512F + VAES implementation of hashAndFillAes1Rx4 (hard-AES semantics
// only). Bit-identical to the scalar hashAndFillAes1Rx4<false> reference in
// aes_hash.cpp for hash, fill_state and the full scratchpad post-state.
// Requires 64-byte alignment of scratchpad/hash/fill_state and a
// scratchpadSize that is a multiple of 64 — callers enforce this; violations
// fall back to the scalar path.
void hashAndFillAes1Rx4_vaes512(void *scratchpad, size_t scratchpadSize, void *hash, void* fill_state);

#endif
