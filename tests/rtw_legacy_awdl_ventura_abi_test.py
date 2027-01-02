#!/usr/bin/env python3
"""Host ASan/UBSan test for Ventura IO80211FamilyLegacy AWDL framing & protocol helpers."""
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

CPP_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <AWDL/RTWAwdlData.hpp>
#include <AWDL/RTWAwdlDataReceive.hpp>
#include <AWDL/RTWAwdlDataReplay.hpp>
#include <AWDL/RTWAwdlElection.hpp>
#include <AWDL/RTWAwdlFrame.hpp>
#include <AWDL/RTWAwdlNativeAction.hpp>
#include <AWDL/RTWAwdlNativeEvents.hpp>
#include <AWDL/RTWAwdlNativeRxMetadata.hpp>
#include <AWDL/RTWAwdlTxTemplate.hpp>

static uint8_t decodeLegacyChanspec(uint16_t flags)
{
    if (!flags) return 0;
    const uint8_t ctl = uint8_t(flags & 0xff);
    const uint16_t bw = flags & 0x3800;
    const uint16_t sb = flags & 0x0700;
    if (bw == 0x1800) {
        if (sb == 0x0100 && ctl > 2) return uint8_t(ctl - 2);
        if (sb == 0x0200 && ctl <= 253) return uint8_t(ctl + 2);
    } else if (bw == 0x2000) {
        static const int8_t kSb80[4] = {-6, -2, 2, 6};
        const unsigned idx = (sb >> 8) & 3;
        const int primary = int(ctl) + kSb80[idx];
        if (primary >= 1 && primary <= 196) return uint8_t(primary);
    }
    return ctl;
}

static uint16_t encodeLegacyChanspec(uint8_t channel)
{
    if (!channel) return 0;
    return uint16_t((channel <= 14 ? 0x2b00 : 0x4600) | channel);
}

static bool sanitizeTemplateTlvs(const uint8_t *in, size_t inLen,
                                 uint8_t *out, size_t outCap, size_t &outLen)
{
    outLen = 0;
    if (!in || !out || !inLen) return false;
    if (inLen >= 16 && in[0] == 0x7f && in[1] == 0x00 &&
        in[2] == 0x17 && in[3] == 0xf2 && in[4] == 0x08) {
        in += 16;
        inLen -= 16;
    }
    RTWAwdl::TlvCursor cursor(in, inLen);
    RTWAwdl::Tlv tlv {};
    while (cursor.next(tlv)) {
        if (tlv.type == 4 || tlv.type == 17 || tlv.type == 18 ||
            tlv.type == 20 || tlv.type == 24)
            continue;
        if (tlv.type == 5 && tlv.length != 21)
            continue;
        if (outLen + 3 + tlv.length > outCap)
            return false;
        out[outLen] = tlv.type;
        RTWAwdl::Election::put16(out + outLen + 1, uint16_t(tlv.length));
        if (tlv.length > 0)
            memcpy(out + outLen + 3, tlv.data, tlv.length);
        outLen += 3 + tlv.length;
    }
    return !cursor.failed();
}

int main()
{
    // 1. Chanspec round-trip and Broadcom 20/40/80 MHz chanspec decode
    assert(decodeLegacyChanspec(encodeLegacyChanspec(6)) == 6);
    assert(decodeLegacyChanspec(encodeLegacyChanspec(44)) == 44);
    assert(decodeLegacyChanspec(encodeLegacyChanspec(149)) == 149);
    assert(decodeLegacyChanspec(0x462c) == 44);
    assert(decodeLegacyChanspec(0x602a) == 36); // 80 MHz center 42, -6 -> 36
    assert(decodeLegacyChanspec(0x612a) == 40); // 80 MHz center 42, -2 -> 40
    assert(decodeLegacyChanspec(0x622a) == 44); // 80 MHz center 42, +2 -> 44

    // 2. Sync template TLV sanitization + NativeAction::build
    const uint8_t localMac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const uint8_t peerMac[6]  = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
    RTWAwdl::Election::Sequence plan {};
    plan.count = 16;
    plan.step = 3;
    for (unsigned i = 0; i < 16; ++i)
        plan.channels[i] = (i % 2 == 0) ? 6 : 149;

    RTWAwdl::Election::State state {};
    assert(state.init(localMac, plan, 1000000ULL, 60, true));

    // Raw Ventura template containing timing TLV 4 (should be stripped),
    // election v1 TLV 5 (21 bytes, should be retained & patched), and version TLV 21 (retained).
    uint8_t rawTlvs[64] {};
    size_t pos = 0;
    rawTlvs[pos++] = 4; rawTlvs[pos++] = 4; rawTlvs[pos++] = 0; pos += 4;
    rawTlvs[pos++] = 5; rawTlvs[pos++] = 21; rawTlvs[pos++] = 0; pos += 21;
    rawTlvs[pos++] = 21; rawTlvs[pos++] = 3; rawTlvs[pos++] = 0;
    rawTlvs[pos++] = 0x50; rawTlvs[pos++] = 0x04; rawTlvs[pos++] = 0x00;

    uint8_t filtered[128] {};
    size_t filteredLen = 0;
    assert(sanitizeTemplateTlvs(rawTlvs, pos, filtered, sizeof(filtered), filteredLen));
    RTWAwdl::TxTemplate tmpl;
    assert(tmpl.replaceTlvs(filtered, filteredLen, 0x10, 0));
    assert(RTWAwdl::NativeAction::valid(tmpl.tlvs(), tmpl.tlvSize()));

    uint8_t psfFrame[512] {};
    const size_t psfLen = RTWAwdl::NativeAction::build(
        state, tmpl, psfFrame, sizeof(psfFrame), 1005000ULL, 1005000U, 0);
    assert(psfLen > 100);
    RTWAwdl::Election::Advertisement parsedAdv {};
    assert(RTWAwdl::Election::parseAdvertisement(psfFrame, psfLen, parsedAdv));
    assert(memcmp(parsedAdv.master, localMac, 6) == 0);

    // 3. Ventura 30-byte addAwdlSnapHeader -> DataCodec::encode -> DataReceive::deliver round-trip
    uint8_t venturaSnapPkt[30 + 48] {};
    memcpy(venturaSnapPkt + 0, peerMac, 6);
    memcpy(venturaSnapPkt + 6, localMac, 6);
    venturaSnapPkt[12] = 0x00; venturaSnapPkt[13] = 64; // 802.3 len
    const uint8_t snapHdr[16] = {
        0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2, 0x08, 0x00,
        0x03, 0x04, 0x07, 0x00, 0x00, 0x00, 0x86, 0xdd
    };
    memcpy(venturaSnapPkt + 14, snapHdr, 16);
    // Minimal valid IPv6 header (40 bytes) + 8-byte ICMPv6 payload
    venturaSnapPkt[30] = 0x60;
    venturaSnapPkt[34] = 0x00; venturaSnapPkt[35] = 8; // payload length = 8
    venturaSnapPkt[36] = 58; // Next Header = ICMPv6
    venturaSnapPkt[37] = 255;

    // Strip 30-byte Ventura SNAP header to 14-byte Ethernet IPv6 (as enqueueEthernetOrSnapData does)
    uint8_t ethOut[14 + 48] {};
    memcpy(ethOut, venturaSnapPkt, 12);
    ethOut[12] = 0x86; ethOut[13] = 0xdd;
    memcpy(ethOut + 14, venturaSnapPkt + 30, 48);
    assert(RTWAwdl::DataCodec::validEthernet(ethOut, sizeof(ethOut)));

    // Encode to 802.11 QoS Data MPDU (from peerMac -> localMac for RX test)
    uint8_t peerEth[14 + 48] {};
    memcpy(peerEth + 0, localMac, 6);
    memcpy(peerEth + 6, peerMac, 6);
    peerEth[12] = 0x86; peerEth[13] = 0xdd;
    memcpy(peerEth + 14, venturaSnapPkt + 30, 48);

    uint8_t mpdu[256] {};
    size_t mpduLen = 0;
    assert(RTWAwdl::DataCodec::encode(peerEth, sizeof(peerEth), mpdu, sizeof(mpdu), 11, 42, mpduLen));

    struct MockPeers {
        const uint8_t *allowed;
        RTWAwdl::DataReplayWindow windows[17] {};
        bool authorized(const uint8_t *addr) const { return memcmp(addr, allowed, 6) == 0; }
        bool acceptData(const uint8_t *addr, unsigned s, uint16_t seq, uint64_t now) {
            return authorized(addr) && s < 17 && windows[s].accept(seq, now);
        }
    } mockPeers {peerMac};

    RTWAwdl::DataReceive rxEngine;
    unsigned deliveredCount = 0;
    size_t got = rxEngine.deliver(
        mpdu, mpduLen, localMac, 2000000ULL, mockPeers,
        [&](const uint8_t *eth, size_t len) -> bool {
            assert(len == sizeof(peerEth));
            assert(memcmp(eth, peerEth, len) == 0);
            ++deliveredCount;
            return true;
        });
    assert(got == 1 && deliveredCount == 1);
    // Duplicate sequence 42 must be suppressed by DataReplayWindow
    got = rxEngine.deliver(
        mpdu, mpduLen, localMac, 2000100ULL, mockPeers,
        [&](const uint8_t *, size_t) -> bool {
            ++deliveredCount;
            return true;
        });
    assert(got == 0 && deliveredCount == 1);

    // 4. NativeEvents & NativeRxMetadata exact Ventura sizes and wireRxTime BE32 offset
    const uint8_t chanDesc[12] = {1, 0, 0, 0, 6, 0, 0, 0, 0x0a, 0x00, 0x00, 0x00};
    uint8_t evStart[RTWAwdl::NativeEvents::startSize] {};
    assert(RTWAwdl::NativeEvents::start(16, 1, localMac, localMac, chanDesc, 12,
                                        0x12345678U, evStart, sizeof(evStart)));
    uint8_t evEnd[RTWAwdl::NativeEvents::endSize] {};
    assert(RTWAwdl::NativeEvents::end(0x12349678U, evEnd, sizeof(evEnd)));
    uint8_t evCache[RTWAwdl::NativeEvents::cacheSize] {};
    assert(RTWAwdl::NativeEvents::cache(peerMac, true, evCache, sizeof(evCache)));

    uint8_t rxMeta[72] {};
    assert(RTWAwdl::NativeRxMetadata::build(peerMac, chanDesc, 12, -52, rxMeta, 72, 0xAABBCCDDU, true));
    const uint32_t wireBe = (uint32_t(rxMeta[48]) << 24) | (uint32_t(rxMeta[49]) << 16) |
                            (uint32_t(rxMeta[50]) << 8) | uint32_t(rxMeta[51]);
    assert(wireBe == 0xAABBCCDDU);

    printf("PASS: Ventura legacy AWDL chanspec, template TLVs, SNAP/IPv6 codec, and event ABI verified\n");
    return 0;
}
"""


def main():
    with tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "test.cpp"
        exe = Path(tmp) / "test"
        src.write_text(CPP_SOURCE, encoding="utf-8")
        subprocess.check_call(
            [
                "clang++",
                "-std=c++17",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsanitize=address,undefined",
                f"-I{ROOT / 'include'}",
                str(src),
                "-o",
                str(exe),
            ]
        )
        subprocess.check_call([str(exe)])


if __name__ == "__main__":
    main()
