#!/usr/bin/env python3
"""Exercise actual RTW88 bridge reservation, PS nullfunc, peer txq, and data TX under ASan/UBSan."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
src = (ROOT / "rtw/hal_rtw88/Rtw88LinuxBridge.cpp").read_text()
block = src[
    src.index("static struct ieee80211_channel *awdlFrequencyChannel(") : src.index(
        "void rtw88LinuxPowerDown("
    )
]
tx_avail_start = src.index("unsigned int rtw88LinuxTxAvailableSlots(")
block += src[tx_avail_start : src.index("bool rtw88LinuxAmpduStart(", tx_avail_start)]

shim = r'''
#include <AWDL/RTWAwdlTxGate.hpp>
#include <HAL/RTWAwdlRadio.hpp>
#include <HAL/RTWAwdlPeer.hpp>
#include <HAL/RTWAwdlInterfaceState.hpp>
#include <HAL/RTWAwdlReceive.hpp>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#define NL80211_BAND_2GHZ 0
#define NL80211_BAND_5GHZ 1
#define NL80211_CHAN_WIDTH_20 20
#define NL80211_IFTYPE_STATION 2
#define NL80211_IFTYPE_ADHOC 1
#define IEEE80211_CHAN_DISABLED 1
#define IEEE80211_CHAN_NO_IR 2
#define IEEE80211_CHAN_RADAR 4
#define IEEE80211_CHAN_NO_OFDM 8
#define IEEE80211_FTYPE_DATA 0x0008
#define IEEE80211_STYPE_NULLFUNC 0x0040
#define IEEE80211_FCTL_TODS 0x0100
#define IEEE80211_FCTL_PM 0x1000
#define IEEE80211_TX_CTL_FIRST_FRAGMENT 1U
#define IEEE80211_TX_CTL_INJECTED 2U
#define IEEE80211_TX_CTL_NO_ACK 4U
#define IEEE80211_TX_CTL_REQ_TX_STATUS 8U
#define IEEE80211_TX_CTL_TX_OFFCHAN 16U
#define IEEE80211_TX_MAX_RATES 4
#define IEEE80211_STA_RX_BW_20 0
#define IEEE80211_AC_VO 0
#define IEEE80211_AC_BE 2
#define GFP_ATOMIC 0
#define BSS_CHANGED_BSSID 1U

using u8 = uint8_t;
using u32 = uint32_t;
using u64 = uint64_t;
class OSObject {};

static void *IOMallocZero(size_t n) { return calloc(1, n); }
static void IOFree(void *p, size_t) { free(p); }
static uint64_t mach_absolute_time() { return 1000000ULL; }
static void absolutetime_to_nanoseconds(uint64_t t, uint64_t *ns) { *ns = t * 1000ULL; }
static void synchronize_rcu() {}

struct ieee80211_channel { unsigned band, flags; uint16_t center_freq, hw_value; };
struct ieee80211_supported_band { ieee80211_channel *channels; int n_channels; };
struct wiphy { ieee80211_supported_band *bands[2]; };
struct ieee80211_sta;
struct ieee80211_vif;
struct ieee80211_txq { ieee80211_vif *vif; ieee80211_sta *sta; uint8_t tid, ac; };
struct ieee80211_sta {
    uint8_t addr[6];
    bool wme;
    ieee80211_txq *txq[17];
    struct Link {
        ieee80211_sta *sta;
        uint8_t addr[6];
        uint32_t supp_rates[2];
        uint8_t rx_nss, bandwidth;
    } deflink, *link[1];
};
struct ieee80211_bss_conf {
    uint8_t addr[6], bssid_buf[6], *bssid;
    ieee80211_channel *chandef_chan;
    int chandef_width;
};
struct ieee80211_vif {
    unsigned type;
    bool no_beacon;
    uint8_t addr[6];
    ieee80211_txq *txq;
    ieee80211_bss_conf bss_conf, *link_conf[1];
};
struct ieee80211_tx_info {
    uint32_t flags;
    unsigned band;
    struct {
        ieee80211_vif *vif;
        ieee80211_sta *sta;
        struct { int8_t idx; uint8_t count; } rates[IEEE80211_TX_MAX_RATES];
    } control;
};
struct sk_buff {
    uint8_t buf[4300];
    uint8_t *data;
    uint32_t len;
    uint16_t queue_mapping;
    ieee80211_tx_info cb;
};
static sk_buff *alloc_skb(u32, int) {
    auto *s = new sk_buff();
    s->data = s->buf;
    s->len = 0;
    return s;
}
static void kfree_skb(sk_buff *s) { delete s; }
static void skb_reserve(sk_buff *s, int n) { s->data += n; }
static void skb_put_data(sk_buff *s, const void *p, u32 n) { memcpy(s->data + s->len, p, n); s->len += n; }
static ieee80211_tx_info *IEEE80211_SKB_CB(sk_buff *s) { return &s->cb; }
static void skb_set_queue_mapping(sk_buff *s, uint16_t q) { s->queue_mapping = q; }
struct ieee80211_tx_control { ieee80211_sta *sta; };
struct ieee80211_ops {
    void (*tx)(struct ieee80211_hw *, ieee80211_tx_control *, sk_buff *);
    int (*add_interface)(struct ieee80211_hw *, ieee80211_vif *);
    void (*remove_interface)(struct ieee80211_hw *, ieee80211_vif *);
    void (*bss_info_changed)(struct ieee80211_hw *, ieee80211_vif *, ieee80211_bss_conf *, u64);
    void (*link_info_changed)(struct ieee80211_hw *, ieee80211_vif *, ieee80211_bss_conf *, u64);
};
struct ieee80211_hw {
    const ieee80211_ops *ops;
    wiphy *wiphy;
    size_t vif_data_size, sta_data_size, txq_data_size;
    struct { struct { ieee80211_channel *chan; int width; uint16_t center_freq1, center_freq2; } chandef; } conf;
};

struct Rtw88AwdlPeerPool {
    struct Entry {
        void *station;
        size_t allocationSize;
        uint8_t address[6];
        bool added, registered, retiring;
    } entries[16];
};
struct Rtw88LinuxContext {
    void *hardware;
    void *vif;
    RTWAwdl::InterfaceState awdlInterface;
    Rtw88AwdlPeerPool *awdlPeers;
    bool awdlRecovery, awdlOnChannel;
    void *awdlVisitChannel, *awdlHomeChannel;
    uint16_t awdlHomeWidthMHz, awdlHomeCenterFrequency;
    uint32_t awdlSavedRcr;
    RTWAwdl::TxGate awdlTxGate;
    RTWAwdl::ReceiveRegistration *awdlReceive;
    void *station;
    bool stationAdded, stationAuthorized;
    bool started, interfaceAdded, allMulticast, awdlDiscovery, scanning;
    uint16_t assocChannel, assocWidthMHz, assocCenterFrequency;
    uint8_t assocBssid[6];
    void *nativeOwner;
    void (*txResume)(void *);
};

static unsigned depth = 0, nullPs1 = 0, nullPs0 = 0, dataSubmitted = 0, actionSubmitted = 0, wakes = 0;
static int enterErr = 0, leaveErr = 0, staAddErr = 0;
struct WiphyGuard {
    explicit WiphyGuard(ieee80211_hw *) { assert(!depth++); }
    ~WiphyGuard() { assert(depth-- == 1); }
};
static void IOSleep(unsigned) {}
static unsigned rtw88_be_tx_avail() { return 128; }
static bool rtw88_add_vif(ieee80211_vif *) { return true; }
static void rtw88_remove_vif(ieee80211_vif *) {}
static bool rtw88_add_sta(ieee80211_vif *, ieee80211_sta *) { return true; }
static void rtw88_remove_sta(ieee80211_sta *) {}
static unsigned airportrtw88_awdl_peer_capacity(ieee80211_hw *) { return 16; }
static int airportrtw88_awdl_tx_drain(ieee80211_hw *) { return 0; }
static int airportrtw88_awdl_sta_add(ieee80211_hw *hw, ieee80211_vif *vif, ieee80211_sta *sta) {
    assert(hw && vif && sta);
    for (unsigned i = 0; i < 17; ++i) {
        assert(sta->txq[i] && sta->txq[i]->sta == sta && sta->txq[i]->vif == vif);
    }
    return staAddErr;
}
static int airportrtw88_awdl_sta_remove(ieee80211_hw *, ieee80211_vif *, ieee80211_sta *) { return 0; }
static int airportrtw88_awdl_enter_channel(ieee80211_hw *hw, ieee80211_channel *t, uint32_t *rcr) {
    if (enterErr) return enterErr;
    *rcr = 0x12345678U;
    hw->conf.chandef.chan = t;
    hw->conf.chandef.width = NL80211_CHAN_WIDTH_20;
    return 0;
}
static int airportrtw88_awdl_leave_channel(ieee80211_hw *hw, ieee80211_vif *, ieee80211_channel *home,
    uint16_t width, uint16_t, const uint8_t *, bool, uint32_t rcr, bool, bool) {
    if (leaveErr) return leaveErr;
    assert(rcr == 0x12345678U);
    hw->conf.chandef.chan = home;
    hw->conf.chandef.width = width;
    return 0;
}
static ieee80211_channel *findChannel(ieee80211_hw *hw, uint16_t chNum) {
    for (int b = 0; b < 2; ++b) {
        auto *band = hw->wiphy->bands[b];
        if (!band) continue;
        for (int i = 0; i < band->n_channels; ++i)
            if (band->channels[i].hw_value == chNum) return &band->channels[i];
    }
    return nullptr;
}
namespace RTWAwdl {
struct ReceiveRegistration { int dummy; };
static bool openReceiver(ReceiveRegistration &, const uint8_t[6]) { return true; }
static void closeReceiver(ReceiveRegistration &) {}
static bool bindReceiver(ReceiveRegistration &, OSObject *, ReceiveHandler) { return true; }
}
#include <AWDL/RTWAwdlLinuxInterface.hpp>
#include <AWDL/RTWAwdlLinuxActionTx.hpp>
#include <AWDL/RTWAwdlLinuxDataTx.hpp>
static void mockTx(ieee80211_hw *, ieee80211_tx_control *, sk_buff *skb) {
    const uint16_t fc = uint16_t(skb->data[0]) | (uint16_t(skb->data[1]) << 8);
    if ((fc & 0xfc) == 0x48) {
        if (fc & IEEE80211_FCTL_PM) ++nullPs1;
        else ++nullPs0;
    } else if ((fc & 0xfc) == 0xd0) {
        ++actionSubmitted;
    } else if ((fc & 0xfc) == 0x88) {
        ++dataSubmitted;
    }
    delete skb;
}
static int mockAddIf(ieee80211_hw *, ieee80211_vif *) { return 0; }
static void mockRemIf(ieee80211_hw *, ieee80211_vif *) {}
static void mockBssChanged(ieee80211_hw *, ieee80211_vif *, ieee80211_bss_conf *, u64) {}
static void onWake(void *) { assert(!depth); ++wakes; }
'''

test_main = r'''
int main() {
    ieee80211_channel ch2[1] = {{NL80211_BAND_2GHZ, 0, 2437, 6}};
    ieee80211_channel ch5[2] = {{NL80211_BAND_5GHZ, 0, 5180, 36}, {NL80211_BAND_5GHZ, 0, 5745, 149}};
    ieee80211_supported_band b2{ch2, 1}, b5{ch5, 2};
    wiphy wp{{&b2, &b5}};
    ieee80211_ops ops{mockTx, mockAddIf, mockRemIf, mockBssChanged, nullptr};
    ieee80211_hw hw{&ops, &wp, 64, 128, 32, {{&ch5[0], 80, 5210, 0}}};
    ieee80211_vif primary{};
    primary.type = NL80211_IFTYPE_STATION;
    const uint8_t pmac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    memcpy(primary.addr, pmac, 6);
    ieee80211_sta apSta{};
    const uint8_t bssid[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    memcpy(apSta.addr, bssid, 6);
    RTWAwdl::ReceiveRegistration rxReg{};

    Rtw88LinuxContext ctx{};
    ctx.hardware = &hw;
    ctx.vif = &primary;
    ctx.awdlReceive = &rxReg;
    ctx.started = true;
    ctx.interfaceAdded = true;
    ctx.station = &apSta;
    ctx.stationAdded = true;
    ctx.assocChannel = 36;
    ctx.assocWidthMHz = 80;
    ctx.assocCenterFrequency = 5210;
    memcpy(ctx.assocBssid, bssid, 6);
    ctx.txResume = onWake;

    const uint8_t awdlMac[6] = {0x06, 0x11, 0x22, 0x33, 0x44, 0x66};
    assert(rtw88LinuxAwdlAddInterface(&ctx, awdlMac));

    // Must block visit before primary RSN authorization completes
    assert(!rtw88LinuxAwdlRadioState(&ctx).ready);
    assert(rtw88LinuxAwdlReserveRadio(&ctx, 5745, 40) == RTWAwdl::RadioReservation::Rejected);

    // Authorize primary station -> radio ready
    assert(rtw88LinuxSetStationAuthorized(&ctx, bssid, true));
    auto st = rtw88LinuxAwdlRadioState(&ctx);
    assert(st.ready && st.frequency == 5180 && !st.recoveryRequired);

    // Peer add/remove allocates and frees all 17 sta->txq slots under ASan
    const uint8_t peerMac[6] = {0x0a, 0xbc, 0xde, 0xf0, 0x12, 0x34};
    assert(rtw88LinuxAwdlSetPeer(&ctx, peerMac, true) == RTWAwdl::PeerResult::Success);

    // Grant visit to channel 149 (5745 MHz) -> sends PS=1 NullFunc, pauses primary TX
    assert(rtw88LinuxAwdlReserveRadio(&ctx, 5745, 40) == RTWAwdl::RadioReservation::Granted);
    assert(nullPs1 == 1 && nullPs0 == 0);
    assert(rtw88LinuxTxAvailableSlots(&ctx) == 0);
    st = rtw88LinuxAwdlRadioState(&ctx);
    assert(st.ready && st.frequency == 5745 && st.recoveryRequired);

    // Submit PSF action + unicast IPv6 data during the live visit
    uint8_t act[40] = {0xd0};
    memset(act + 4, 0xff, 6);
    memcpy(act + 10, awdlMac, 6);
    const uint8_t awdlBssid[6] = {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
    memcpy(act + 16, awdlBssid, 6);
    const uint8_t body[7] = {127, 0x00, 0x17, 0xf2, 8, 0x10, 0};
    memcpy(act + 24, body, 7);
    assert(rtw88LinuxAwdlTransmitAction(&ctx, act, sizeof(act), 5745));
    assert(actionSubmitted == 1);

    uint8_t eth[14 + 48] = {};
    memcpy(eth, peerMac, 6);
    memcpy(eth + 6, awdlMac, 6);
    eth[12] = 0x86; eth[13] = 0xdd;
    eth[14] = 0x60; eth[14 + 4] = 0; eth[14 + 5] = 8; eth[14 + 6] = 58; eth[14 + 7] = 64;
    eth[14 + 8] = 0xfe; eth[14 + 9] = 0x80;
    eth[14 + 24] = 0xfe; eth[14 + 25] = 0x80;
    uint8_t mpdu[256] = {};
    size_t mpduLen = 0;
    assert(RTWAwdl::DataCodec::encode(eth, sizeof(eth), mpdu, sizeof(mpdu), 1, 1, mpduLen));
    assert(rtw88LinuxAwdlTransmitData(&ctx, mpdu, mpduLen, 5745, 1050000ULL));
    assert(dataSubmitted == 1);

    // Restore returns to home VHT80 channel, sends PS=0 NullFunc, resumes primary TX
    assert(rtw88LinuxAwdlRestore(&ctx) == 0);
    assert(nullPs0 == 1 && wakes == 2 && rtw88LinuxTxAvailableSlots(&ctx) == 128);
    assert(hw.conf.chandef.chan == &ch5[0] && hw.conf.chandef.width == 80);

    // Quiesce cleans up peer + secondary VIF with zero ASan leaks
    assert(rtw88LinuxAwdlQuiesce(&ctx));
    IOFree(ctx.awdlPeers, sizeof(Rtw88AwdlPeerPool));
    puts("PASS: RTW88 AWDL bridge radio visits, PS nullfunc, peer txq, action/data TX, and quiesce verified");
    return 0;
}
'''

with tempfile.TemporaryDirectory(prefix="rtw88-awdl-bridge-") as tmp:
    cpp = Path(tmp) / "test.cpp"
    exe = Path(tmp) / "test"
    cpp.write_text(shim + block + test_main)
    subprocess.run(
        [
            "xcrun",
            "clang++",
            "-std=c++14",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-I" + str(ROOT / "include"),
            str(cpp),
            "-o",
            str(exe),
        ],
        check=True,
    )
    subprocess.run([str(exe)], check=True, timeout=15)
