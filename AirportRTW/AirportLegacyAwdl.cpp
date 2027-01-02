/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
#include "AirportLegacyAwdl.hpp"
#include "AirportRTW.hpp"

#include <AWDL/RTWAwdlFrame.hpp>
#include <AWDL/RTWAwdlNativeAction.hpp>
#include <AWDL/RTWAwdlNativeEvents.hpp>
#include <AWDL/RTWAwdlNativeRxMetadata.hpp>
#include <kern/clock.h>
#include <mach/mach_time.h>

#define super OSObject
OSDefineMetaClassAndStructors(AirportLegacyAwdl, OSObject)

namespace {

// Verified 96-byte TxPacketRequest layout in Ventura IO80211FamilyLegacy
// (IO80211VirtualInterface::dequeueTxPackets @ 0xffffff80021a7f5c).
struct LegacyVenturaTxPacketRequest {
    uint16_t flags;
    uint16_t totalRequested;
    uint32_t reserved0;
    uint16_t maxPackets[8];
    mbuf_t packets[8];
    uint16_t remainingMask;
    uint16_t reserved1[3];
};
static_assert(sizeof(LegacyVenturaTxPacketRequest) == 96,
              "Ventura TxPacketRequest must be 96 bytes");

static inline uint16_t readLe16(const uint8_t *p)
{
    return uint16_t(p[0]) | (uint16_t(p[1]) << 8);
}

static inline uint32_t readLe32(const uint8_t *p)
{
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

static inline uint32_t readBe32(const uint8_t *p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

static inline bool validUnicastMac(const uint8_t *mac)
{
    if (!mac || (mac[0] & 1))
        return false;
    uint8_t bits = 0;
    for (unsigned i = 0; i < 6; ++i)
        bits |= mac[i];
    return bits != 0;
}

static inline bool validPresenceValue(uint32_t v)
{
    return v != 0 && v <= 16 && (v & (v - 1)) == 0;
}

} // namespace

AirportLegacyAwdl *AirportLegacyAwdl::withController(AirportRTW *controller, RTWCore *hal)
{
    if (!controller || !hal)
        return nullptr;
    auto *obj = new AirportLegacyAwdl;
    if (obj && !obj->initWithController(controller, hal)) {
        obj->release();
        return nullptr;
    }
    return obj;
}

#if !defined(AIRPORT_WCL) && __IO80211_TARGET >= __MAC_13_0

bool AirportLegacyAwdl::initWithController(AirportRTW *controller, RTWCore *hal)
{
    if (!super::init() || !controller || !hal)
        return false;

    controller_ = controller;
    hal_ = hal;
    hal_->retain();

    workLoop_ = controller_->getWorkLoop();
    if (!workLoop_)
        return false;
    workLoop_->retain();

    if (!hardwareSupported())
        return false;

    rxLock_ = IOSimpleLockAlloc();
    rxRing_ = static_cast<RxSlot *>(IOMalloc(sizeof(RxSlot) * kRxCapacity));
    actionQueue_ = static_cast<ActionTxSlot *>(IOMalloc(sizeof(ActionTxSlot) * kActionTxCapacity));
    dataQueue_ = static_cast<DataTxSlot *>(IOMalloc(sizeof(DataTxSlot) * kDataTxCapacity));
    dataReceive_ = new RTWAwdl::DataReceive;
    if (!rxLock_ || !rxRing_ || !actionQueue_ || !dataQueue_ || !dataReceive_)
        return false;

    bzero(rxRing_, sizeof(RxSlot) * kRxCapacity);
    bzero(actionQueue_, sizeof(ActionTxSlot) * kActionTxCapacity);
    bzero(dataQueue_, sizeof(DataTxSlot) * kDataTxCapacity);

    windowTimer_ = IOTimerEventSource::timerEventSource(this, &AirportLegacyAwdl::onTimerFired);
    rxInterrupt_ = IOInterruptEventSource::interruptEventSource(this, &AirportLegacyAwdl::onRxInterrupt);
    if (!windowTimer_ || !rxInterrupt_)
        return false;

    if (workLoop_->addEventSource(windowTimer_) != kIOReturnSuccess) {
        OSSafeReleaseNULL(windowTimer_);
        return false;
    }
    if (workLoop_->addEventSource(rxInterrupt_) != kIOReturnSuccess) {
        workLoop_->removeEventSource(windowTimer_);
        OSSafeReleaseNULL(windowTimer_);
        OSSafeReleaseNULL(rxInterrupt_);
        return false;
    }
    rxInterrupt_->enable();
    return true;
}

void AirportLegacyAwdl::free()
{
    close();

    if (windowTimer_) {
        windowTimer_->cancelTimeout();
        if (workLoop_)
            workLoop_->removeEventSource(windowTimer_);
        OSSafeReleaseNULL(windowTimer_);
    }
    if (rxInterrupt_) {
        rxInterrupt_->disable();
        if (workLoop_)
            workLoop_->removeEventSource(rxInterrupt_);
        OSSafeReleaseNULL(rxInterrupt_);
    }
    if (dataReceive_) {
        delete dataReceive_;
        dataReceive_ = nullptr;
    }
    if (rxRing_) {
        IOFree(rxRing_, sizeof(RxSlot) * kRxCapacity);
        rxRing_ = nullptr;
    }
    if (actionQueue_) {
        IOFree(actionQueue_, sizeof(ActionTxSlot) * kActionTxCapacity);
        actionQueue_ = nullptr;
    }
    if (dataQueue_) {
        IOFree(dataQueue_, sizeof(DataTxSlot) * kDataTxCapacity);
        dataQueue_ = nullptr;
    }
    if (rxLock_) {
        IOSimpleLockFree(rxLock_);
        rxLock_ = nullptr;
    }
    OSSafeReleaseNULL(workLoop_);
    OSSafeReleaseNULL(hal_);
    super::free();
}

bool AirportLegacyAwdl::hardwareSupported() const
{
    if (!hal_)
        return false;
    const uint32_t needed = RTWAwdl::FrameTransport | RTWAwdl::ManualVisits |
                            RTWAwdl::PeerStations | RTWAwdl::QuiescentRemoval;
    return (hal_->awdlHardwareSupport() & needed) == needed &&
           hal_->awdlPeerCapacity() > 0;
}

uint64_t AirportLegacyAwdl::clockNowUs()
{
    uint64_t ns = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
    return ns / 1000;
}

uint16_t AirportLegacyAwdl::frequencyForChannel(uint8_t channel)
{
    if (channel >= 1 && channel <= 13)
        return uint16_t(2407 + 5 * channel);
    if (channel == 14)
        return 2484;
    if (channel >= 36 && channel <= 177)
        return uint16_t(5000 + 5 * channel);
    return 0;
}

uint8_t AirportLegacyAwdl::channelForFrequency(uint16_t frequency)
{
    if (frequency >= 2412 && frequency <= 2472 && (frequency - 2407) % 5 == 0)
        return uint8_t((frequency - 2407) / 5);
    if (frequency == 2484)
        return 14;
    if (frequency >= 5180 && frequency <= 5885 && (frequency - 5000) % 5 == 0)
        return uint8_t((frequency - 5000) / 5);
    return 0;
}

void AirportLegacyAwdl::describeChannel(uint8_t number, apple80211_channel &out)
{
    bzero(&out, sizeof(out));
    out.version = APPLE80211_VERSION;
    out.channel = number;
    out.flags = APPLE80211_C_FLAG_20MHZ | APPLE80211_C_FLAG_ACTIVE |
                (number <= 14 ? APPLE80211_C_FLAG_2GHZ : APPLE80211_C_FLAG_5GHZ);
}

uint8_t AirportLegacyAwdl::decodeLegacyChanspec(uint16_t flags)
{
    if (!flags)
        return 0;
    const uint8_t ctl = uint8_t(flags & 0xff);
    // Broadcom WL_CHANSPEC: 20 MHz stores primary channel directly in low byte;
    // 40/80 MHz stores center channel with sideband offset in bits 8..10.
    const uint16_t bw = flags & 0x3800;
    const uint16_t sb = flags & 0x0700;
    if (bw == 0x1800) { // 40 MHz
        if (sb == 0x0100 && ctl > 2)
            return uint8_t(ctl - 2);
        if (sb == 0x0200 && ctl <= 253)
            return uint8_t(ctl + 2);
    } else if (bw == 0x2000) { // 80 MHz
        static const int8_t kSb80[4] = {-6, -2, 2, 6};
        const unsigned idx = (sb >> 8) & 3;
        const int primary = int(ctl) + kSb80[idx];
        if (primary >= 1 && primary <= 196)
            return uint8_t(primary);
    }
    return ctl;
}

uint16_t AirportLegacyAwdl::encodeLegacyChanspec(uint8_t channel)
{
    if (!channel)
        return 0;
    // Broadcom 20 MHz chanspec: 2G=0x1000|0x0800|ch (0x1800|ch) or 5G=0x4000|0x0600|ch (0x4600|ch)
    return uint16_t((channel <= 14 ? 0x2b00 : 0x4600) | channel);
}

bool AirportLegacyAwdl::channelNumberAllowed(uint8_t channel) const
{
    const uint16_t freq = frequencyForChannel(channel);
    return freq != 0 && hal_ && hal_->awdlChannelAllowed(freq);
}

bool AirportLegacyAwdl::radioReady() const
{
    if (!hal_ || fault_)
        return false;
    const auto radio = hal_->awdlRadioState();
    return radio.ready && radio.frequency != 0 &&
           (!radio.recoveryRequired ||
            (scheduler_.phase() != RTWAwdl::WindowScheduler::Phase::Stopped &&
             scheduler_.phase() != RTWAwdl::WindowScheduler::Phase::Failed));
}

IOReturn AirportLegacyAwdl::prepareRadio(const uint8_t mac[6])
{
    if (!hal_ || !hardwareSupported())
        return kIOReturnUnsupported;
    if (!validUnicastMac(mac))
        return kIOReturnBadArgument;
    if (owns_) {
        if (memcmp(localMac_, mac, 6) == 0)
            return kIOReturnSuccess;
        close();
    }

    fault_ = false;
    if (!hal_->addAwdlInterface(mac))
        return kIOReturnNotReady;

    owns_ = true;
    memcpy(localMac_, mac, 6);

    RTWAwdl::Election::Sequence plan {};
    plan.count = 16;
    plan.step = 3;
    const uint8_t social[3] = {6, 44, 149};
    unsigned count = 0;
    for (uint8_t ch : social) {
        if (channelNumberAllowed(ch))
            plan.channels[count++] = ch;
    }
    if (count == 0) {
        // Fallback to channel 6 if regulatory table hasn't settled yet.
        plan.channels[count++] = 6;
    }
    for (unsigned i = count; i < 16; ++i)
        plan.channels[i] = plan.channels[i % count];

    const uint64_t now = clockNowUs();
    if (!state_.init(mac, plan, now, metric_, true)) {
        hal_->quiesceAwdlInterface();
        owns_ = false;
        return kIOReturnBadArgument;
    }

    presenceMode_ = 4;
    masterChannel_ = plan.channels[0];
    secondaryMasterChannel_ = count > 1 ? plan.channels[1] : plan.channels[0];
    syncState_ = 1;
    syncEnabled_ = false;
    afTxMode_ = 0;
    peerRssiThreshold_ = -85;
    windowOpen_ = false;

    bzero(&syncParams_, sizeof(syncParams_));
    syncParams_.version = APPLE80211_VERSION;
    syncParams_.availability_window_length = 16;
    syncParams_.availability_window_period = 16;
    syncParams_.extension_length = 16;
    syncParams_.synchronization_frame_period = 110;

    bzero(&extParams_, sizeof(extParams_));
    extParams_.version = APPLE80211_VERSION;
    extParams_.unk1 = 3;
    extParams_.unk2 = 3;
    extParams_.unk3 = 3;
    extParams_.unk4 = 3;

    bzero(&rssiThresholds_, sizeof(rssiThresholds_));
    rssiThresholds_.version = APPLE80211_VERSION;

    bzero(syncStateBytes_, sizeof(syncStateBytes_));
    const uint32_t ver = APPLE80211_VERSION;
    const uint32_t one = 1;
    memcpy(syncStateBytes_ + 0, &ver, 4);
    memcpy(syncStateBytes_ + 4, &one, 4);
    memcpy(syncStateBytes_ + 8, mac, 6);
    memcpy(syncStateBytes_ + 16, &one, 4);

    bzero(&chanSeq_, sizeof(chanSeq_));
    chanSeq_.version = APPLE80211_VERSION;
    chanSeq_.length = 16;
    chanSeq_.encoding = 1;
    chanSeq_.step_count = 3;
    chanSeq_.fill_channel = 0xff;
    for (unsigned i = 0; i < 16; ++i)
        chanSeq_.seqs[i].flags = encodeLegacyChanspec(plan.channels[i]);

    bzero(samples_, sizeof(samples_));
    sampleNext_ = 0;
    clearQueues();
    return kIOReturnSuccess;
}

void AirportLegacyAwdl::bindInterface(IO80211VirtualInterface *vif)
{
    vif_ = vif;
}

IOReturn AirportLegacyAwdl::open(IO80211VirtualInterface *vif, const uint8_t mac[6])
{
    if (!vif)
        return kIOReturnBadArgument;
    const IOReturn ret = prepareRadio(mac);
    if (ret != kIOReturnSuccess)
        return ret;
    vif_ = vif;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setEnabled(bool enabled)
{
    if (!owns_ || !vif_ || !hal_)
        return kIOReturnNotReady;

    if (!enabled) {
        active_ = false;
        pumpDeadlineUs_ = 0;
        hal_->setAwdlReceiver(nullptr, nullptr);
        scheduler_.stop();
        windowOpen_ = false;
        if (windowTimer_)
            windowTimer_->cancelTimeout();
        windowDeadlineUs_ = 0;
        clearQueues();
        clearAllPeers();
        return kIOReturnSuccess;
    }

    if (active_)
        return kIOReturnSuccess;

    fault_ = false;
    active_ = true;
    if (!hal_->setAwdlReceiver(this, &AirportLegacyAwdl::onRadioReceive)) {
        active_ = false;
        return kIOReturnError;
    }
    if (syncEnabled_ && !startWhenAuthorized()) {
        hal_->setAwdlReceiver(nullptr, nullptr);
        active_ = false;
        return kIOReturnError;
    }
    return kIOReturnSuccess;
}

void AirportLegacyAwdl::close()
{
    active_ = false;
    syncEnabled_ = false;
    pumpDeadlineUs_ = 0;

    if (hal_ && owns_)
        hal_->setAwdlReceiver(nullptr, nullptr);

    scheduler_.stop();
    windowOpen_ = false;
    windowDeadlineUs_ = 0;
    if (windowTimer_)
        windowTimer_->cancelTimeout();

    clearAllPeers();
    clearQueues();

    if (hal_ && owns_)
        hal_->quiesceAwdlInterface();

    owns_ = false;
    vif_ = nullptr;
    psfTemplate_.clear();
    miTemplate_.clear();
    pendingTemplate_.clear();
    rawTemplateLen_ = 0;
    miActive_ = false;
    miCounterValid_ = false;
    if (dataReceive_)
        dataReceive_->reset();
}

bool AirportLegacyAwdl::currentChannel(apple80211_channel &out) const
{
    if (!owns_ || fault_)
        return false;
    uint8_t ch = state_.channel(clockNowUs());
    if (!ch)
        ch = uint8_t(masterChannel_ ? masterChannel_ : 6);
    describeChannel(ch, out);
    return true;
}

void AirportLegacyAwdl::publishDiagnostics(IOService *service) const
{
    if (!service)
        return;
    service->setProperty("RTWAwdlOpen", owns_);
    service->setProperty("RTWAwdlActive", active_);
    service->setProperty("RTWAwdlSyncEnabled", syncEnabled_);
    service->setProperty("RTWAwdlSynchronized", state_.synchronized);
    service->setProperty("RTWAwdlSyncRole", uint64_t(state_.syncRole), 32);
    service->setProperty("RTWAwdlWindowVisits", windowVisitCount_, 64);
    service->setProperty("RTWAwdlRxActions", rxActionCount_, 64);
    service->setProperty("RTWAwdlTxActions", txActionCount_, 64);
    service->setProperty("RTWAwdlRxData", rxDataCount_, 64);
    service->setProperty("RTWAwdlTxData", txDataCount_, 64);
}

// ---------------------------------------------------------------------------
// SchedulerAdapter
// ---------------------------------------------------------------------------

uint64_t AirportLegacyAwdl::SchedulerAdapter::nowUs() const
{
    return clockNowUs();
}

bool AirportLegacyAwdl::SchedulerAdapter::ready() const
{
    return owner_.radioReady();
}

bool AirportLegacyAwdl::SchedulerAdapter::channelAllowed(uint8_t channel) const
{
    return owner_.channelNumberAllowed(channel);
}

uint8_t AirportLegacyAwdl::SchedulerAdapter::currentChannel() const
{
    if (!owner_.hal_)
        return 0;
    const auto radio = owner_.hal_->awdlRadioState();
    return radio.ready ? channelForFrequency(radio.frequency) : 0;
}

RTWAwdl::WindowDriver::Reservation
AirportLegacyAwdl::SchedulerAdapter::reserve(uint8_t channel, uint32_t durationMs)
{
    const uint16_t freq = frequencyForChannel(channel);
    if (!owner_.hal_ || !freq || !durationMs || durationMs > 100)
        return Reservation::Rejected;
    switch (owner_.hal_->reserveAwdlRadio(freq, durationMs)) {
    case RTWAwdl::RadioReservation::Granted:
        __sync_fetch_and_add(&owner_.windowVisitCount_, 1);
        return Reservation::Granted;
    case RTWAwdl::RadioReservation::Rejected:
        return Reservation::Rejected;
    case RTWAwdl::RadioReservation::RecoveryRequired:
    default:
        return Reservation::RecoveryRequired;
    }
}

bool AirportLegacyAwdl::SchedulerAdapter::restore()
{
    return owner_.hal_ && owner_.hal_->restoreAwdlRadio();
}

bool AirportLegacyAwdl::SchedulerAdapter::wireTime(uint64_t hostUs, uint32_t &wireUs) const
{
    if (hostUs > clockNowUs())
        return false;
    wireUs = uint32_t(hostUs);
    return true;
}

bool AirportLegacyAwdl::SchedulerAdapter::armTimer(uint64_t deadlineUs, uint64_t)
{
    owner_.windowDeadlineUs_ = deadlineUs;
    return owner_.rearmTimer();
}

void AirportLegacyAwdl::SchedulerAdapter::cancelTimer()
{
    owner_.windowDeadlineUs_ = 0;
    owner_.rearmTimer();
}

bool AirportLegacyAwdl::SchedulerAdapter::windowStart(const RTWAwdl::ScheduledWindow &window,
                                                      uint32_t wireUs)
{
    if (!owner_.active_ || !owner_.vif_ || owner_.windowOpen_)
        return false;
    apple80211_channel chan {};
    describeChannel(window.channel, chan);
    uint8_t payload[RTWAwdl::NativeEvents::startSize];
    if (!RTWAwdl::NativeEvents::start(window.counter, window.role, window.parent, window.root,
                                      reinterpret_cast<const uint8_t *>(&chan), sizeof(chan),
                                      wireUs, payload, sizeof(payload)))
        return false;
    owner_.windowOpen_ = true;
    owner_.vif_->retain();
    owner_.vif_->reportDataPathEvents(RTWAwdl::NativeEvents::startEvent, payload, sizeof(payload));
    owner_.vif_->release();
    return true;
}

bool AirportLegacyAwdl::SchedulerAdapter::windowEnd(const RTWAwdl::ScheduledWindow &,
                                                    uint32_t wireUs)
{
    if (!owner_.windowOpen_ || !owner_.vif_)
        return false;
    uint8_t payload[RTWAwdl::NativeEvents::endSize];
    if (!RTWAwdl::NativeEvents::end(wireUs, payload, sizeof(payload)))
        return false;
    owner_.windowOpen_ = false;
    owner_.vif_->retain();
    owner_.vif_->reportDataPathEvents(RTWAwdl::NativeEvents::endEvent, payload, sizeof(payload));
    owner_.vif_->release();
    return true;
}

// ---------------------------------------------------------------------------
// Timers & RX/TX Workloop Servicing
// ---------------------------------------------------------------------------

bool AirportLegacyAwdl::startWhenAuthorized()
{
    if (!hal_)
        return false;
    if (!hal_->prepareAwdlRadio()) {
        pumpDeadlineUs_ = clockNowUs() + 100000;
        return rearmTimer();
    }
    return scheduler_.start(100000, 5000);
}

bool AirportLegacyAwdl::rearmTimer()
{
    if (!windowTimer_)
        return false;
    if (!active_) {
        windowTimer_->cancelTimeout();
        return true;
    }
    uint64_t deadline = windowDeadlineUs_;
    if (pumpDeadlineUs_ && (!deadline || pumpDeadlineUs_ < deadline))
        deadline = pumpDeadlineUs_;
    if (!deadline) {
        windowTimer_->cancelTimeout();
        return true;
    }
    const uint64_t now = clockNowUs();
    uint64_t delayUs = deadline > now ? (deadline - now) : 1;
    if (delayUs > UINT32_MAX)
        delayUs = UINT32_MAX;
    const bool ok = windowTimer_->setTimeoutUS(static_cast<UInt32>(delayUs)) == kIOReturnSuccess;
    if (!ok)
        windowTimer_->cancelTimeout();
    return ok;
}

void AirportLegacyAwdl::onTimerFired(OSObject *owner, IOTimerEventSource *)
{
    auto *me = OSDynamicCast(AirportLegacyAwdl, owner);
    if (!me)
        return;
    me->retain();
    me->serviceTimer();
    me->release();
}

void AirportLegacyAwdl::serviceTimer()
{
    if (!active_ || servicing_)
        return;
    servicing_ = true;
    windowDeadlineUs_ = 0;
    pumpDeadlineUs_ = 0;

    if (syncEnabled_ && scheduler_.phase() == RTWAwdl::WindowScheduler::Phase::Stopped) {
        if (!startWhenAuthorized())
            fault_ = true;
    }
    if (scheduler_.phase() == RTWAwdl::WindowScheduler::Phase::Failed)
        (void)scheduler_.recover();

    scheduler_.service();
    if (scheduler_.phase() == RTWAwdl::WindowScheduler::Phase::Failed)
        fault_ = true;

    if (active_ && !fault_ && scheduler_.phase() == RTWAwdl::WindowScheduler::Phase::Open)
        serviceTransmit();

    if (active_ && syncEnabled_ && !fault_ &&
        scheduler_.phase() == RTWAwdl::WindowScheduler::Phase::Stopped) {
        pumpDeadlineUs_ = clockNowUs() + 100000;
    }

    servicing_ = false;
    if (active_)
        rearmTimer();
}

void AirportLegacyAwdl::onRadioReceive(OSObject *owner, const uint8_t *frame, size_t length,
                                       const RTWAwdl::ReceiveMetadata &meta)
{
    auto *me = static_cast<AirportLegacyAwdl *>(owner);
    if (!me || !me->rxLock_ || !me->rxRing_ || !frame || length < 24 || length > sizeof(RxSlot::bytes))
        return;
    const uint32_t wireNow = uint32_t(clockNowUs());
    const IOInterruptState irq = IOSimpleLockLockDisableInterrupt(me->rxLock_);
    if (me->active_ && me->rxCount_ < kRxCapacity) {
        RxSlot &slot = me->rxRing_[(me->rxHead_ + me->rxCount_) % kRxCapacity];
        memcpy(slot.bytes, frame, length);
        slot.length = uint16_t(length);
        slot.rssi = meta.rssi;
        slot.frequency = meta.frequency;
        slot.wireRxTime = wireNow;
        slot.isAction = (meta.kind == RTWAwdl::FrameKind::Action);
        ++me->rxCount_;
        if (me->rxInterrupt_)
            me->rxInterrupt_->interruptOccurred(nullptr, nullptr, 0);
    }
    IOSimpleLockUnlockEnableInterrupt(me->rxLock_, irq);
}

void AirportLegacyAwdl::onRxInterrupt(OSObject *owner, IOInterruptEventSource *, int)
{
    auto *me = OSDynamicCast(AirportLegacyAwdl, owner);
    if (!me)
        return;
    me->retain();
    me->drainRx();
    me->release();
}

void AirportLegacyAwdl::drainRx()
{
    if (!rxLock_ || !rxRing_)
        return;
    for (unsigned i = 0; i < kRxCapacity && active_; ++i) {
        RxSlot slot {};
        bool haveSlot = false;
        const IOInterruptState irq = IOSimpleLockLockDisableInterrupt(rxLock_);
        if (rxCount_ > 0) {
            const RxSlot &src = rxRing_[rxHead_];
            slot.length = src.length;
            slot.rssi = src.rssi;
            slot.frequency = src.frequency;
            slot.wireRxTime = src.wireRxTime;
            slot.isAction = src.isAction;
            memcpy(slot.bytes, src.bytes, src.length);
            rxHead_ = (rxHead_ + 1) % kRxCapacity;
            --rxCount_;
            haveSlot = true;
        }
        IOSimpleLockUnlockEnableInterrupt(rxLock_, irq);
        if (!haveSlot)
            break;

        const uint64_t now = clockNowUs();
        if (slot.isAction)
            deliverActionToFamily(slot, now);
        else
            deliverDataToFamily(slot, now);
    }
}

void AirportLegacyAwdl::deliverActionToFamily(const RxSlot &slot, uint64_t now)
{
    if (!active_ || !vif_ || slot.length < 40)
        return;
    RTWAwdl::ActionInfo info {};
    if (RTWAwdl::parseFrame(slot.bytes, slot.length, info) != RTWAwdl::ParseResult::Valid ||
        (info.subtype != 0 && info.subtype != 3))
        return;
    if (!validUnicastMac(slot.bytes + 10) || memcmp(slot.bytes + 10, localMac_, 6) == 0)
        return;

    const uint8_t chNum = channelForFrequency(slot.frequency);
    if (!chNum)
        return;
    apple80211_channel chan {};
    bzero(&chan, sizeof(chan));
    chan.version = APPLE80211_VERSION;
    chan.channel = chNum;
    chan.flags = APPLE80211_C_FLAG_20MHZ |
                 (chNum <= 14 ? APPLE80211_C_FLAG_2GHZ : APPLE80211_C_FLAG_5GHZ);

    int32_t clampedRssi = slot.rssi;
    if (clampedRssi >= 0)
        clampedRssi = -55;
    if (clampedRssi < -127)
        clampedRssi = -127;

    uint8_t meta72[RTWAwdl::NativeRxMetadata::size];
    if (!RTWAwdl::NativeRxMetadata::build(slot.bytes + 10,
                                          reinterpret_cast<const uint8_t *>(&chan),
                                          sizeof(chan), clampedRssi, meta72, sizeof(meta72),
                                          slot.wireRxTime, true))
        return;

    const uint32_t age = uint32_t(now) - slot.wireRxTime;
    const uint64_t receivedUs = (age <= 3000000 && now >= age) ? (now - age) : now;
    if (clampedRssi >= peerRssiThreshold_ &&
        state_.receiveAction(slot.bytes, slot.length, receivedUs) >= 0) {
        AdvSample &sample = samples_[sampleNext_++ % 16];
        bzero(&sample, sizeof(sample));
        if (RTWAwdl::Election::parseAdvertisement(slot.bytes, slot.length, sample.advertisement)) {
            sample.valid = true;
            sample.receivedUs = receivedUs;
            memcpy(sample.peer, slot.bytes + 10, 6);
        }
    }

    const size_t bodyLen = slot.length - 24;
    mbuf_t m = nullptr;
    unsigned int maxChunks = 1;
    if (mbuf_allocpacket(MBUF_DONTWAIT, bodyLen, &maxChunks, &m) != 0 || !m)
        return;
    mbuf_setlen(m, bodyLen);
    mbuf_pkthdr_setlen(m, bodyLen);
    memcpy(mbuf_data(m), slot.bytes + 24, bodyLen);

    __sync_fetch_and_add(&rxActionCount_, 1);
    // Verified in BootKernelExtensions.kc (IO80211AWDLPeerManager::actionFrameInput @
    // 0xffffff8002132b24): actionFrameInput takes ownership of m on all paths
    // (stores m into AFRing or calls mbuf_freem(m)). Never free m after bpfTapInput!
    vif_->retain();
    vif_->bpfTapInput(m, 12 /* DLT_RAW */, meta72, sizeof(meta72));
    vif_->release();
}

void AirportLegacyAwdl::deliverDataToFamily(const RxSlot &slot, uint64_t now)
{
    if (!active_ || !vif_ || !dataReceive_ || slot.length < 40)
        return;
    const uint8_t *srcMac = slot.bytes + 10;
    if (!validUnicastMac(srcMac) || memcmp(srcMac, localMac_, 6) == 0)
        return;

    // Auto-track known election peers or cached peers for RX replay protection.
    if (findPeer(srcMac) < 0 && state_.find(srcMac) >= 0)
        (void)ensurePeerInstalled(srcMac, true, false);

    struct PeerLookup {
        AirportLegacyAwdl &owner;
        bool authorized(const uint8_t *addr) const {
            const int idx = owner.findPeer(addr);
            return idx >= 0 && owner.peers_[idx].used &&
                   (owner.peers_[idx].cached || owner.peers_[idx].traffic);
        }
        bool acceptData(const uint8_t *addr, unsigned stream, uint16_t seq, uint64_t ts) {
            if (stream >= 17)
                return false;
            const int idx = owner.findPeer(addr);
            return idx >= 0 && owner.peers_[idx].windows[stream].accept(seq, ts);
        }
    } peerAdapter {*this};

    const uint32_t age = uint32_t(now) - slot.wireRxTime;
    const uint64_t rxUs = (age <= 3000000 && now >= age) ? (now - age) : now;

    dataReceive_->deliver(
        slot.bytes, slot.length, localMac_, rxUs, peerAdapter,
        [this](const uint8_t *eth, size_t ethLen) -> bool {
            if (!active_ || !vif_ || ethLen < 54)
                return false;
            mbuf_t m = nullptr;
            unsigned int maxChunks = 1;
            if (mbuf_allocpacket(MBUF_DONTWAIT, ethLen, &maxChunks, &m) != 0 || !m)
                return false;
            mbuf_setlen(m, ethLen);
            mbuf_pkthdr_setlen(m, ethLen);
            if (ifnet_t ifp = vif_->getIfnet())
                mbuf_pkthdr_setrcvif(m, ifp);
            memcpy(mbuf_data(m), eth, ethLen);
            __sync_fetch_and_add(&rxDataCount_, 1);
            // Verified in BootKernelExtensions.kc (IO80211VirtualInterface::inputPacket @
            // 0xffffff80021aa4c4): inputPacket consumes m (passes to ifnet_input or frees).
            vif_->retain();
            vif_->inputPacket(m, nullptr);
            vif_->release();
            return true;
        });
}

void AirportLegacyAwdl::serviceTransmit()
{
    if (!active_ || !hal_)
        return;

    const auto &window = scheduler_.window();
    uint64_t now = clockNowUs();
    const uint16_t frequency = frequencyForChannel(window.channel);
    if (!frequency)
        return;

    if (pendingQueueMask_ && vif_) {
        const uint32_t mask = pendingQueueMask_;
        pendingQueueMask_ = 0;
        handlePacketTxRequest(vif_, mask);
        now = clockNowUs();
    }

    // 1. Periodic Synchronization Frame (PSF, subtype 0)
    if (afTxMode_ == 0 && scheduler_.canTransmit(now) &&
        (lastPsfChannel_ != window.channel || now >= nextPsfUs_)) {
        size_t len = 0;
        if (psfTemplate_.size() > 0) {
            len = RTWAwdl::NativeAction::build(state_, psfTemplate_, scratchFrame_,
                                               sizeof(scratchFrame_), now, uint32_t(now), 0);
        } else {
            len = RTWAwdl::Election::buildSynchronization(
                state_, scratchFrame_, sizeof(scratchFrame_), now, uint32_t(now), uint32_t(now), 0);
        }
        if (len && hal_->transmitAwdlAction(scratchFrame_, len, frequency))
            __sync_fetch_and_add(&txActionCount_, 1);
        lastPsfChannel_ = window.channel;
        nextPsfUs_ = now + uint64_t(state_.psfPeriod ? state_.psfPeriod : 110) * 1000;
    }

    // 2. Broadcast Master Indication (MI, subtype 3)
    const uint16_t eaw = uint16_t(window.counter / (window.presence ? window.presence : 1));
    now = clockNowUs();
    if (active_ && miActive_ && now >= miStartUs_ &&
        (!miCounterValid_ || lastMiEaw_ != eaw) && scheduler_.canTransmit(now)) {
        const size_t len = RTWAwdl::NativeAction::build(
            state_, miTemplate_, scratchFrame_, sizeof(scratchFrame_), now, uint32_t(now), 3);
        if (len && hal_->transmitAwdlAction(scratchFrame_, len, frequency)) {
            lastMiEaw_ = eaw;
            miCounterValid_ = true;
            __sync_fetch_and_add(&txActionCount_, 1);
        }
    }

    // 3. Unicast OOB MI action frames
    for (unsigned budget = 0; budget < kOobTxCapacity && active_ && oobCount_ > 0; ++budget) {
        OobTxSlot &slot = oobQueue_[oobHead_];
        now = clockNowUs();
        const int idx = state_.find(slot.peer);
        if (now < slot.queuedUs || now - slot.queuedUs > 3000000 || idx < 0) {
            slot.action.clear();
            oobHead_ = (oobHead_ + 1) % kOobTxCapacity;
            --oobCount_;
            continue;
        }
        if (state_.peers[idx].channel(now) != window.channel || !scheduler_.canTransmit(now))
            break;
        const size_t len = RTWAwdl::NativeAction::build(
            state_, slot.action, scratchFrame_, sizeof(scratchFrame_), now, uint32_t(now), 3);
        if (!len) {
            slot.action.clear();
            oobHead_ = (oobHead_ + 1) % kOobTxCapacity;
            --oobCount_;
            continue;
        }
        memcpy(scratchFrame_ + 4, slot.peer, 6);
        if (!hal_->transmitAwdlAction(scratchFrame_, len, frequency))
            break;
        __sync_fetch_and_add(&txActionCount_, 1);
        slot.action.clear();
        oobHead_ = (oobHead_ + 1) % kOobTxCapacity;
        --oobCount_;
    }

    // 4. Queued BPF DLT_RAW action frames from IO80211AWDLPeerManager / p2pd
    if (actionQueue_) {
        for (unsigned budget = 0; budget < 4 && active_ && actionCount_ > 0; ++budget) {
            ActionTxSlot &slot = actionQueue_[actionHead_];
            now = clockNowUs();
            if (now < slot.queuedUs || now - slot.queuedUs > 3000000) {
                actionHead_ = (actionHead_ + 1) % kActionTxCapacity;
                --actionCount_;
                continue;
            }
            if (slot.channel != 0 && slot.channel != window.channel)
                break;
            if (!scheduler_.canTransmit(now))
                break;
            // Stamp current monotonic wire time into vendor action phyTime/targetTime (+32, +36)
            if (slot.length >= 40 && slot.frame[24] == 0x7f &&
                slot.frame[26] == 0x17 && slot.frame[27] == 0xf2 && slot.frame[28] == 0x08) {
                const uint32_t wire = uint32_t(now);
                RTWAwdl::Election::put32(slot.frame + 32, wire);
                RTWAwdl::Election::put32(slot.frame + 36, wire);
            }
            if (!hal_->transmitAwdlAction(slot.frame, slot.length, frequency))
                break;
            __sync_fetch_and_add(&txActionCount_, 1);
            actionHead_ = (actionHead_ + 1) % kActionTxCapacity;
            --actionCount_;
        }
    }

    // 5. Queued IPv6 AWDL data packets
    if (dataQueue_) {
        for (unsigned budget = 0; budget < 8 && active_ && dataCount_ > 0; ++budget) {
            DataTxSlot &slot = dataQueue_[dataHead_];
            now = clockNowUs();
            if (now < slot.queuedUs || now - slot.queuedUs > 3000000) {
                dataHead_ = (dataHead_ + 1) % kDataTxCapacity;
                --dataCount_;
                continue;
            }
            const bool isGroup = (slot.bytes[0] & 1) != 0;
            if (!isGroup && !ensurePeerInstalled(slot.bytes, true, false))
                break;
            const int peerIdx = isGroup ? -1 : state_.find(slot.bytes);
            if (peerIdx >= 0) {
                const uint8_t peerChan = state_.peers[peerIdx].channel(now);
                if (peerChan != 0 && peerChan != window.channel)
                    break;
            }
            if (!scheduler_.canTransmit(now, isGroup))
                break;

            size_t mpduLen = 0;
            if (!RTWAwdl::DataCodec::encode(slot.bytes, slot.length, scratchFrame_,
                                            sizeof(scratchFrame_), state_.frameCounter++,
                                            state_.dataCounter, mpduLen)) {
                dataHead_ = (dataHead_ + 1) % kDataTxCapacity;
                --dataCount_;
                continue;
            }
            if (!hal_->transmitAwdlData(scratchFrame_, mpduLen, frequency, window.endUs))
                break;
            ++state_.dataCounter;
            __sync_fetch_and_add(&txDataCount_, 1);
            dataHead_ = (dataHead_ + 1) % kDataTxCapacity;
            --dataCount_;
        }
    }

    now = clockNowUs();
    if (window.endUs > now + 2500)
        pumpDeadlineUs_ = now + 1000;
}

// ---------------------------------------------------------------------------
// Outbound BPF Action & Ethernet/SNAP Data Paths
// ---------------------------------------------------------------------------

int AirportLegacyAwdl::handleBpfActionOutput(mbuf_t m)
{
    if (!m)
        return 0;
    const size_t totalLen = mbuf_pkthdr_len(m);
    if (!active_ || !owns_ || !actionQueue_ || totalLen < 72 + 16 ||
        totalLen > 72 + sizeof(ActionTxSlot::frame) - 24) {
        mbuf_freem(m);
        return 0;
    }

    uint8_t txHdr[72];
    if (mbuf_copydata(m, 0, sizeof(txHdr), txHdr) != 0) {
        mbuf_freem(m);
        return 0;
    }
    const size_t bodyLen = totalLen - 72;
    uint8_t frame[sizeof(ActionTxSlot::frame)];
    bzero(frame, 24);
    frame[0] = 0xd0; // IEEE 802.11 Action
    memcpy(frame + 4, txHdr, 6);        // RA / Destination MAC
    memcpy(frame + 10, localMac_, 6);   // TA / Local awdl0 MAC
    memcpy(frame + 16, bssid_, 6);      // AWDL BSSID
    const uint16_t seqCtrl = uint16_t((state_.frameCounter++ & 0x0fff) << 4);
    frame[22] = uint8_t(seqCtrl);
    frame[23] = uint8_t(seqCtrl >> 8);
    if (mbuf_copydata(m, 72, bodyLen, frame + 24) != 0) {
        mbuf_freem(m);
        return 0;
    }
    mbuf_freem(m);

    // Verify Apple AWDL vendor action prefix (0x7f, 0x00, 0x17, 0xf2, 0x08).
    if (frame[24] != 0x7f || frame[25] != 0x00 || frame[26] != 0x17 ||
        frame[27] != 0xf2 || frame[28] != 0x08) {
        return 0;
    }

    const uint32_t reqChan32 = readLe32(txHdr + 16);
    const uint8_t reqChan = reqChan32 <= 196 ? uint8_t(reqChan32) : 0;
    const uint64_t now = clockNowUs();

    if (scheduler_.phase() == RTWAwdl::WindowScheduler::Phase::Open &&
        scheduler_.canTransmit(now) &&
        (reqChan == 0 || reqChan == scheduler_.window().channel)) {
        const uint16_t freq = frequencyForChannel(scheduler_.window().channel);
        const uint32_t wire = uint32_t(now);
        RTWAwdl::Election::put32(frame + 32, wire);
        RTWAwdl::Election::put32(frame + 36, wire);
        if (freq && hal_->transmitAwdlAction(frame, 24 + bodyLen, freq)) {
            __sync_fetch_and_add(&txActionCount_, 1);
            return 0;
        }
    }

    if (actionCount_ < kActionTxCapacity) {
        ActionTxSlot &slot = actionQueue_[(actionHead_ + actionCount_) % kActionTxCapacity];
        slot.queuedUs = now;
        slot.length = uint16_t(24 + bodyLen);
        slot.channel = reqChan;
        memcpy(slot.dest, txHdr, 6);
        memcpy(slot.frame, frame, 24 + bodyLen);
        ++actionCount_;
        pumpDeadlineUs_ = now + 1;
        rearmTimer();
    }
    return 0;
}

bool AirportLegacyAwdl::enqueueEthernetOrSnapData(const uint8_t *raw, size_t rawLen)
{
    if (!active_ || !syncEnabled_ || !dataQueue_ || !raw || dataCount_ >= kDataTxCapacity)
        return false;

    DataTxSlot &slot = dataQueue_[(dataHead_ + dataCount_) % kDataTxCapacity];

    // Case 1: Ventura IO80211AWDLPeerManager::addAwdlSnapHeader 30-byte framing:
    //   [0..5]=dst, [6..11]=src, [12..13]=802.3 len,
    //   [14..23]={aa,aa,03,00,17,f2,08,00,03,04}, [24..25]=seq, [26..27]=0, [28..29]={86,dd},
    //   [30..]=IPv6 packet (>= 40 bytes).
    static const uint8_t kSnapPrefix[10] = {0xaa, 0xaa, 0x03, 0x00, 0x17, 0xf2, 0x08, 0x00, 0x03, 0x04};
    if (rawLen >= 30 + 40 && rawLen <= 30 + RTWAwdl::DataCodec::mtu &&
        memcmp(raw + 14, kSnapPrefix, sizeof(kSnapPrefix)) == 0 &&
        raw[28] == 0x86 && raw[29] == 0xdd) {
        const size_t ipv6Len = rawLen - 30;
        memcpy(slot.bytes, raw, 12);
        memcpy(slot.bytes + 6, localMac_, 6);
        slot.bytes[12] = 0x86;
        slot.bytes[13] = 0xdd;
        memcpy(slot.bytes + 14, raw + 30, ipv6Len);
        const size_t ethLen = 14 + ipv6Len;
        if (!RTWAwdl::DataCodec::validEthernet(slot.bytes, ethLen))
            return false;
        slot.length = uint16_t(ethLen);
        slot.queuedUs = clockNowUs();
        ++dataCount_;
        return true;
    }

    // Case 2: Standard 14-byte Ethernet IPv6 frame ([12..13]={86,dd}).
    if (rawLen >= 14 + 40 && rawLen <= 14 + RTWAwdl::DataCodec::mtu &&
        raw[12] == 0x86 && raw[13] == 0xdd) {
        memcpy(slot.bytes, raw, rawLen);
        memcpy(slot.bytes + 6, localMac_, 6);
        if (!RTWAwdl::DataCodec::validEthernet(slot.bytes, rawLen))
            return false;
        slot.length = uint16_t(rawLen);
        slot.queuedUs = clockNowUs();
        ++dataCount_;
        return true;
    }

    return false;
}

void AirportLegacyAwdl::handlePacketTxRequest(IO80211VirtualInterface *vif, uint32_t queueMask)
{
    if (!vif || !owns_ || !active_)
        return;

    LegacyVenturaTxPacketRequest req {};
    uint16_t total = 0;
    for (unsigned q = 0; q < 8; ++q) {
        if (queueMask == 0 || (queueMask & (1u << q)) != 0) {
            req.maxPackets[q] = 8;
            total = uint16_t(total + 8);
        }
    }
    if (total == 0) {
        for (unsigned q = 0; q < 8; ++q)
            req.maxPackets[q] = 8;
        total = 64;
    }
    req.totalRequested = total;

    vif->dequeueTxPackets(reinterpret_cast<TxPacketRequest *>(&req));

    bool queuedAny = false;
    uint8_t pktScratch[30 + RTWAwdl::DataCodec::mtu];
    for (unsigned q = 0; q < 8; ++q) {
        mbuf_t pkt = req.packets[q];
        while (pkt) {
            mbuf_t next = mbuf_nextpkt(pkt);
            mbuf_setnextpkt(pkt, nullptr);
            const size_t pktLen = mbuf_pkthdr_len(pkt);
            int status = kIOReturnOutputDropped;
            if (pktLen >= 54 && pktLen <= sizeof(pktScratch) &&
                mbuf_copydata(pkt, 0, pktLen, pktScratch) == 0) {
                if (enqueueEthernetOrSnapData(pktScratch, pktLen)) {
                    status = kIOReturnSuccess;
                    queuedAny = true;
                }
            }
            // Verified in BootKernelExtensions.kc (IO80211VirtualInterface::reportTransmitStatus @
            // 0xffffff80021a6801): reportTransmitStatus calls mbuf_freem(pkt) itself!
            // Never call mbuf_freem(pkt) after reportTransmitStatus!
            vif->reportTransmitStatus(pkt, status, nullptr);
            pkt = next;
        }
    }

    if (req.remainingMask != 0)
        pendingQueueMask_ |= req.remainingMask;

    if (queuedAny) {
        pumpDeadlineUs_ = clockNowUs() + 1;
        rearmTimer();
        if (!servicing_ && scheduler_.phase() == RTWAwdl::WindowScheduler::Phase::Open)
            serviceTransmit();
    }
}

UInt32 AirportLegacyAwdl::handleVirtualOutputPacket(mbuf_t m, IO80211VirtualInterface *)
{
    if (!m)
        return kIOReturnOutputDropped;
    const size_t pktLen = mbuf_pkthdr_len(m);
    uint8_t pktScratch[30 + RTWAwdl::DataCodec::mtu];
    bool ok = false;
    if (pktLen >= 54 && pktLen <= sizeof(pktScratch) &&
        mbuf_copydata(m, 0, pktLen, pktScratch) == 0) {
        ok = enqueueEthernetOrSnapData(pktScratch, pktLen);
    }
    mbuf_freem(m);
    if (ok) {
        pumpDeadlineUs_ = clockNowUs() + 1;
        rearmTimer();
        if (!servicing_ && scheduler_.phase() == RTWAwdl::WindowScheduler::Phase::Open)
            serviceTransmit();
        return kIOReturnOutputSuccess;
    }
    return kIOReturnOutputDropped;
}

// ---------------------------------------------------------------------------
// Peer Management
// ---------------------------------------------------------------------------

int AirportLegacyAwdl::findPeer(const uint8_t mac[6]) const
{
    if (!mac)
        return -1;
    for (unsigned i = 0; i < kMaxPeers; ++i) {
        if (peers_[i].used && memcmp(peers_[i].address, mac, 6) == 0)
            return int(i);
    }
    return -1;
}

bool AirportLegacyAwdl::ensurePeerInstalled(const uint8_t mac[6], bool markCached, bool markTraffic)
{
    if (!hal_ || !validUnicastMac(mac) || memcmp(mac, localMac_, 6) == 0)
        return false;
    int idx = findPeer(mac);
    if (idx >= 0) {
        if (markCached)
            peers_[idx].cached = true;
        if (markTraffic)
            peers_[idx].traffic = true;
        return peers_[idx].installed;
    }

    unsigned usedCount = 0;
    int freeIdx = -1;
    for (unsigned i = 0; i < kMaxPeers; ++i) {
        if (peers_[i].used)
            ++usedCount;
        else if (freeIdx < 0)
            freeIdx = int(i);
    }
    const uint32_t cap = hal_->awdlPeerCapacity();
    if (freeIdx < 0 || usedCount >= cap)
        return false;

    if (hal_->setAwdlPeer(mac, true) != RTWAwdl::PeerResult::Success)
        return false;

    PeerSlot &slot = peers_[freeIdx];
    bzero(&slot, sizeof(slot));
    memcpy(slot.address, mac, 6);
    slot.used = true;
    slot.installed = true;
    slot.cached = markCached;
    slot.traffic = markTraffic;
    return true;
}

void AirportLegacyAwdl::removePeerInstalled(const uint8_t mac[6], bool clearCached, bool clearTraffic)
{
    const int idx = findPeer(mac);
    if (idx < 0)
        return;
    PeerSlot &slot = peers_[idx];
    if (clearCached)
        slot.cached = false;
    if (clearTraffic)
        slot.traffic = false;
    if (!slot.cached && !slot.traffic) {
        if (slot.installed && hal_)
            (void)hal_->setAwdlPeer(slot.address, false);
        bzero(&slot, sizeof(slot));
    }
}

void AirportLegacyAwdl::clearAllPeers()
{
    for (unsigned i = 0; i < kMaxPeers; ++i) {
        if (peers_[i].used && peers_[i].installed && hal_)
            (void)hal_->setAwdlPeer(peers_[i].address, false);
        bzero(&peers_[i], sizeof(peers_[i]));
    }
    bzero(trafficPeer_, sizeof(trafficPeer_));
}

void AirportLegacyAwdl::clearQueues()
{
    if (rxLock_) {
        const IOInterruptState irq = IOSimpleLockLockDisableInterrupt(rxLock_);
        rxHead_ = rxCount_ = 0;
        IOSimpleLockUnlockEnableInterrupt(rxLock_, irq);
    }
    actionHead_ = actionCount_ = 0;
    dataHead_ = dataCount_ = 0;
    oobHead_ = oobCount_ = 0;
    for (unsigned i = 0; i < kOobTxCapacity; ++i) {
        oobQueue_[i].action.clear();
        oobQueue_[i].queuedUs = 0;
        bzero(oobQueue_[i].peer, 6);
    }
    pendingQueueMask_ = 0;
}

bool AirportLegacyAwdl::sanitizeTemplateTlvs(const uint8_t *in, size_t inLen,
                                             uint8_t *out, size_t outCap,
                                             size_t &outLen) const
{
    outLen = 0;
    if (!in || !out || inLen == 0)
        return false;

    // Strip optional 16-byte Apple AWDL vendor action header if caller included it.
    if (inLen >= 16 && in[0] == 0x7f && in[1] == 0x00 &&
        in[2] == 0x17 && in[3] == 0xf2 && in[4] == 0x08) {
        in += 16;
        inLen -= 16;
    }

    RTWAwdl::TlvCursor cursor(in, inLen);
    RTWAwdl::Tlv tlv {};
    while (cursor.next(tlv)) {
        // Strip scheduler-owned timing/tree TLVs {4, 17, 18, 20, 24} and malformed TLV 5
        // so RTWAwdl::NativeAction::build always accepts the template while preserving
        // all Apple service/identity/data-path/version/HT/VHT TLVs.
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

// ---------------------------------------------------------------------------
// IOCTL Handlers
// ---------------------------------------------------------------------------

IOReturn AirportLegacyAwdl::getSyncEnabled(apple80211_awdl_sync_enabled *data) const
{
    if (!data)
        return kIOReturnBadArgument;
    bzero(data, sizeof(*data));
    data->version = APPLE80211_VERSION;
    data->enabled = syncEnabled_ ? 1 : 0;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setSyncEnabled(const apple80211_awdl_sync_enabled *data)
{
    if (!data)
        return kIOReturnBadArgument;
    const bool next = data->enabled != 0;
    if (syncEnabled_ == next)
        return kIOReturnSuccess;
    syncEnabled_ = next;
    if (!syncEnabled_) {
        scheduler_.stop();
        windowOpen_ = false;
        pumpDeadlineUs_ = 0;
        rearmTimer();
        return kIOReturnSuccess;
    }
    nextPsfUs_ = 0;
    miCounterValid_ = false;
    if (active_) {
        if (!startWhenAuthorized())
            return kIOReturnError;
        pumpDeadlineUs_ = clockNowUs() + 1;
        rearmTimer();
    }
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getSyncFrameTemplate(apple80211_awdl_sync_frame_template *data) const
{
    if (!data || !data->payload || rawTemplateLen_ == 0)
        return kIOReturnError;
    data->version = APPLE80211_VERSION;
    const uint32_t copyLen = data->payload_len < rawTemplateLen_ && data->payload_len != 0
                                 ? data->payload_len
                                 : rawTemplateLen_;
    data->payload_len = copyLen;
    memcpy(data->payload, rawTemplateCopy_, copyLen);
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setSyncFrameTemplate(const apple80211_awdl_sync_frame_template *data)
{
    if (!data || !data->payload || data->payload_len == 0 || data->payload_len > sizeof(tlvFilterBuf_))
        return kIOReturnBadArgument;

    const uint32_t saveLen = data->payload_len <= sizeof(rawTemplateCopy_)
                                 ? data->payload_len
                                 : sizeof(rawTemplateCopy_);
    memcpy(rawTemplateCopy_, data->payload, saveLen);
    rawTemplateLen_ = saveLen;

    size_t filteredLen = 0;
    if (!sanitizeTemplateTlvs(static_cast<const uint8_t *>(data->payload), data->payload_len,
                              tlvFilterBuf_, sizeof(tlvFilterBuf_), filteredLen))
        return kIOReturnBadArgument;

    if (filteredLen == 0) {
        psfTemplate_.clear();
        nextPsfUs_ = 0;
        return kIOReturnSuccess;
    }
    if (!pendingTemplate_.replaceTlvs(tlvFilterBuf_, filteredLen, 0x10, 0) ||
        !RTWAwdl::NativeAction::valid(pendingTemplate_.tlvs(), pendingTemplate_.tlvSize())) {
        pendingTemplate_.clear();
        return kIOReturnBadArgument;
    }
    psfTemplate_ = pendingTemplate_;
    pendingTemplate_.clear();
    nextPsfUs_ = 0;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getBssid(apple80211_awdl_bssid *data) const
{
    if (!data)
        return kIOReturnBadArgument;
    bzero(data, sizeof(*data));
    data->version = APPLE80211_VERSION;
    memcpy(data->bssid, bssid_, 6);
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setBssid(const apple80211_awdl_bssid *data)
{
    if (!data)
        return kIOReturnBadArgument;
    uint8_t bits = 0;
    for (unsigned i = 0; i < 6; ++i)
        bits |= data->bssid[i];
    if (bits != 0)
        memcpy(bssid_, data->bssid, 6);
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getElectionId(apple80211_awdl_election_id *data) const
{
    if (!data)
        return kIOReturnBadArgument;
    data->version = APPLE80211_VERSION;
    data->election_id = electionId_;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setElectionId(const apple80211_awdl_election_id *data)
{
    if (!data)
        return kIOReturnBadArgument;
    electionId_ = data->election_id;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getElectionMetric(apple80211_awdl_election_metric *data) const
{
    if (!data)
        return kIOReturnBadArgument;
    data->version = APPLE80211_VERSION;
    data->metric = metric_;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setElectionMetric(const apple80211_awdl_election_metric *data)
{
    if (!data)
        return kIOReturnBadArgument;
    metric_ = data->metric;
    state_.metric = metric_;
    if (memcmp(state_.master, state_.mac, 6) == 0)
        state_.masterMetric = metric_;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getMasterChannel(apple80211_awdl_master_channel *data) const
{
    if (!data)
        return kIOReturnBadArgument;
    data->version = APPLE80211_VERSION;
    data->master_channel = masterChannel_;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setMasterChannel(const apple80211_awdl_master_channel *data)
{
    if (!data)
        return kIOReturnBadArgument;
    if (data->master_channel > 0 && data->master_channel <= 196 &&
        channelNumberAllowed(uint8_t(data->master_channel))) {
        masterChannel_ = uint16_t(data->master_channel);
        state_.setSocialChannel(0, uint8_t(masterChannel_), clockNowUs());
        chanSeq_.seqs[0].flags = encodeLegacyChanspec(uint8_t(masterChannel_));
    }
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getSecondaryMasterChannel(
    apple80211_awdl_secondary_master_channel *data) const
{
    if (!data)
        return kIOReturnBadArgument;
    data->version = APPLE80211_VERSION;
    data->secondary_master_channel = secondaryMasterChannel_;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setSecondaryMasterChannel(
    const apple80211_awdl_secondary_master_channel *data)
{
    if (!data)
        return kIOReturnBadArgument;
    if (data->secondary_master_channel == 0) {
        secondaryMasterChannel_ = 0;
        return kIOReturnSuccess;
    }
    if (data->secondary_master_channel <= 196 &&
        channelNumberAllowed(uint8_t(data->secondary_master_channel))) {
        secondaryMasterChannel_ = uint16_t(data->secondary_master_channel);
        state_.setSocialChannel(1, uint8_t(secondaryMasterChannel_), clockNowUs());
        chanSeq_.seqs[1].flags = encodeLegacyChanspec(uint8_t(secondaryMasterChannel_));
    }
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getMinRate(apple80211_awdl_min_rate *data) const
{
    if (!data)
        return kIOReturnBadArgument;
    data->version = APPLE80211_VERSION;
    data->min_rate = 12; // 6 Mbps OFDM in 500 kbps units
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setMinRate(const apple80211_awdl_min_rate *data)
{
    return data ? kIOReturnSuccess : kIOReturnBadArgument;
}

IOReturn AirportLegacyAwdl::getRssiThresholds(
    apple80211_awdl_election_rssi_thresholds *data) const
{
    if (!data)
        return kIOReturnBadArgument;
    *data = rssiThresholds_;
    data->version = APPLE80211_VERSION;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setRssiThresholds(
    const apple80211_awdl_election_rssi_thresholds *data)
{
    if (!data)
        return kIOReturnBadArgument;
    rssiThresholds_ = *data;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getChannelSequence(
    apple80211_awdl_sync_channel_sequence *data) const
{
    if (!data)
        return kIOReturnBadArgument;
    *data = chanSeq_;
    data->version = APPLE80211_VERSION;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setChannelSequence(
    const apple80211_awdl_sync_channel_sequence *data)
{
    if (!data)
        return kIOReturnBadArgument;
    if (data->length == 0 || data->length > 32)
        return kIOReturnBadArgument;

    const uint8_t step = data->step_count;
    if (!validPresenceValue(uint32_t(step) + 1))
        return kIOReturnUnsupported;

    RTWAwdl::Election::Sequence seq {};
    seq.count = 16;
    seq.step = step;

    uint8_t parsed[16] {};
    unsigned validCount = 0;
    const unsigned limit = data->length < 16 ? data->length : 16;
    for (unsigned i = 0; i < limit; ++i) {
        const uint8_t ch = decodeLegacyChanspec(data->seqs[i].flags);
        if (ch != 0 && channelNumberAllowed(ch)) {
            parsed[i] = ch;
            ++validCount;
        } else {
            parsed[i] = 0;
        }
    }
    if (validCount == 0)
        return kIOReturnBadArgument;

    const uint8_t fallback = masterChannel_ && channelNumberAllowed(uint8_t(masterChannel_))
                                 ? uint8_t(masterChannel_)
                                 : 6;
    for (unsigned i = 0; i < 16; ++i) {
        uint8_t ch = parsed[i % limit];
        if (ch == 0)
            ch = (i > 0 && seq.channels[i - 1] != 0) ? seq.channels[i - 1] : fallback;
        seq.channels[i] = ch;
    }

    const uint64_t now = clockNowUs();
    if (!state_.setSequence(seq, now))
        return kIOReturnBadArgument;

    presenceMode_ = uint32_t(step) + 1;
    chanSeq_ = *data;
    chanSeq_.version = APPLE80211_VERSION;
    chanSeq_.length = 16;
    chanSeq_.step_count = step;
    for (unsigned i = 0; i < 16; ++i)
        chanSeq_.seqs[i].flags = encodeLegacyChanspec(seq.channels[i]);

    nextPsfUs_ = 0;
    if (active_ && syncEnabled_) {
        pumpDeadlineUs_ = now + 1;
        rearmTimer();
    }
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getPresenceMode(apple80211_awdl_presence_mode *data) const
{
    if (!data)
        return kIOReturnBadArgument;
    data->version = APPLE80211_VERSION;
    data->mode = presenceMode_;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setPresenceMode(const apple80211_awdl_presence_mode *data)
{
    if (!data || !validPresenceValue(data->mode) || data->mode > 4)
        return kIOReturnUnsupported;
    presenceMode_ = data->mode;
    chanSeq_.step_count = uint8_t(data->mode - 1);
    state_.setPresence(uint8_t(data->mode), clockNowUs());
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getExtensionParams(
    apple80211_awdl_extension_state_machine_parameter *data) const
{
    if (!data)
        return kIOReturnBadArgument;
    *data = extParams_;
    data->version = APPLE80211_VERSION;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setExtensionParams(
    const apple80211_awdl_extension_state_machine_parameter *data)
{
    if (!data)
        return kIOReturnBadArgument;
    extParams_ = *data;
    state_.minExtension[0] = uint8_t(data->unk1 > 255 ? 3 : data->unk1);
    state_.minExtension[1] = uint8_t(data->unk2 > 255 ? 3 : data->unk2);
    state_.minExtension[2] = uint8_t(data->unk3 > 255 ? 3 : data->unk3);
    state_.minExtension[3] = uint8_t(data->unk4 > 255 ? 3 : data->unk4);
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getSyncState(void *payload) const
{
    if (!payload)
        return kIOReturnBadArgument;
    uint32_t ver = APPLE80211_VERSION;
    memcpy(payload, &ver, 4);
    memcpy(static_cast<uint8_t *>(payload) + 4, &syncState_, 4);
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setSyncState(const void *payload)
{
    if (!payload)
        return kIOReturnBadArgument;
    const auto *raw = static_cast<const uint8_t *>(payload);
    // Verified in BootKernelExtensions.kc:
    // - Userland setAwdlSyncState passes 8 bytes: +0=version(1), +4=state (0=off, 1=on).
    // - Kernel programChipWithNewMaster passes 24 bytes: +0=0, +4=1, +8..13=parentMac[6],
    //   +16=role (1=master/self, 2=follower/peer), +20=mode_flags (0x20).
    const uint32_t word0 = readLe32(raw + 0);
    const uint32_t word1 = readLe32(raw + 4);
    syncState_ = word1;
    if (word1 == 0) {
        apple80211_awdl_sync_enabled off {APPLE80211_VERSION, 0, 0};
        return setSyncEnabled(&off);
    }

    if (word0 == 0) {
        memcpy(syncStateBytes_, raw, sizeof(syncStateBytes_));
        const uint32_t role = readLe32(raw + 16);
        const uint8_t *parentMac = raw + 8;
        const uint8_t modeFlags = raw[20];
        const uint64_t now = clockNowUs();
        if (role == 2 && validUnicastMac(parentMac) &&
            memcmp(parentMac, localMac_, 6) != 0) {
            state_.setSyncRole(2, parentMac);
            if (modeFlags & 0x20)
                state_.selectNativeParent(parentMac, nullptr, false);
        } else {
            state_.setSyncRole(1, localMac_);
            state_.clearNativeParent();
        }
        state_.elect(now);
        nextPsfUs_ = 0;
        miCounterValid_ = false;
        if (active_ && syncEnabled_) {
            pumpDeadlineUs_ = now + 1;
            rearmTimer();
        }
    }
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getSyncParams(apple80211_awdl_sync_params *data) const
{
    if (!data)
        return kIOReturnBadArgument;
    *data = syncParams_;
    data->version = APPLE80211_VERSION;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setSyncParams(const apple80211_awdl_sync_params *data)
{
    if (!data)
        return kIOReturnBadArgument;
    syncParams_ = *data;
    if (data->synchronization_frame_period >= 40 && data->synchronization_frame_period <= 1000)
        state_.psfPeriod = uint16_t(data->synchronization_frame_period);
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getCapabilities(apple80211_awdl_cap *data) const
{
    if (!data)
        return kIOReturnBadArgument;
    data->version = APPLE80211_VERSION;
    data->cap = APPLE80211_AWDL_CAP_CCA_STATS;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getAfTxMode(apple80211_awdl_af_tx_mode *data) const
{
    if (!data)
        return kIOReturnBadArgument;
    data->version = APPLE80211_VERSION;
    data->mode = afTxMode_;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setAfTxMode(const apple80211_awdl_af_tx_mode *data)
{
    if (!data)
        return kIOReturnBadArgument;
    afTxMode_ = uint32_t(data->mode);
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setOobRequest(const apple80211_awdl_oob_request *data, bool automatic)
{
    if (!data)
        return kIOReturnBadArgument;
    const auto *raw = reinterpret_cast<const uint8_t *>(data);

    if (automatic) {
        if (data->unk4 == 0 || data->data_len == 0) {
            miTemplate_.clear();
            miActive_ = false;
            miCounterValid_ = false;
            return kIOReturnSuccess;
        }
    } else {
        if (!validUnicastMac(raw + 4) || memcmp(raw + 4, localMac_, 6) == 0)
            return kIOReturnBadArgument;
        if (!active_ || !syncEnabled_ || oobCount_ >= kOobTxCapacity)
            return kIOReturnNotReady;
    }

    if (data->data_len > sizeof(data->data) || data->data_len > sizeof(tlvFilterBuf_))
        return kIOReturnBadArgument;

    size_t filteredLen = 0;
    if (!sanitizeTemplateTlvs(data->data, data->data_len, tlvFilterBuf_,
                              sizeof(tlvFilterBuf_), filteredLen))
        return kIOReturnBadArgument;

    if (!pendingTemplate_.replaceTlvs(tlvFilterBuf_, filteredLen, 0x10, 3) ||
        !RTWAwdl::NativeAction::valid(pendingTemplate_.tlvs(), pendingTemplate_.tlvSize())) {
        pendingTemplate_.clear();
        return kIOReturnBadArgument;
    }

    const uint64_t now = clockNowUs();
    if (automatic) {
        const bool same = miTemplate_.tlvSize() == pendingTemplate_.tlvSize() &&
                          (miTemplate_.tlvSize() == 0 ||
                           (miTemplate_.tlvs() &&
                            memcmp(miTemplate_.tlvs(), pendingTemplate_.tlvs(),
                                   miTemplate_.tlvSize()) == 0));
        miTemplate_ = pendingTemplate_;
        miActive_ = true;
        if (!same) {
            const uint32_t delayUs = data->unk3 <= 1000000 ? data->unk3 : 0;
            miStartUs_ = now + delayUs;
            miCounterValid_ = false;
        }
    } else {
        OobTxSlot &slot = oobQueue_[(oobHead_ + oobCount_) % kOobTxCapacity];
        slot.action = pendingTemplate_;
        slot.queuedUs = now;
        memcpy(slot.peer, raw + 4, 6);
        ++oobCount_;
    }
    pendingTemplate_.clear();

    if (active_) {
        pumpDeadlineUs_ = now + 1;
        rearmTimer();
    }
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getPeerCacheMaxSize(apple80211_peer_cache_maximum_size *data) const
{
    if (!data || !hal_)
        return kIOReturnBadArgument;
    data->version = APPLE80211_VERSION;
    const uint32_t cap = hal_->awdlPeerCapacity();
    data->max_peers = cap > kMaxPeers ? kMaxPeers : cap;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setPeerCacheControl(const void *payload)
{
    if (!payload || !owns_ || !vif_)
        return kIOReturnNotReady;
    const auto *raw = static_cast<const uint8_t *>(payload);
    const uint32_t op = readLe32(raw + 4);
    const uint8_t *peerMac = raw + 8;
    if (!validUnicastMac(peerMac) || memcmp(peerMac, localMac_, 6) == 0)
        return kIOReturnBadArgument;
    if (op != 0 && op != 2 && op != 6)
        return kIOReturnUnsupported;

    const bool add = (op != 2);
    if (add) {
        if (!ensurePeerInstalled(peerMac, true, false))
            return kIOReturnNoResources;
    } else {
        removePeerInstalled(peerMac, true, false);
    }

    uint8_t evt[RTWAwdl::NativeEvents::cacheSize];
    if (RTWAwdl::NativeEvents::cache(peerMac, add, evt, sizeof(evt))) {
        vif_->retain();
        vif_->reportDataPathEvents(RTWAwdl::NativeEvents::cacheEvent, evt, sizeof(evt));
        vif_->release();
    }
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setPeerTrafficRegistration(const void *payload)
{
    if (!payload || !owns_)
        return kIOReturnNotReady;
    // Verified in BootKernelExtensions.kc (setAwdlPeerTrafficRegistration @ 0xffffff800212f10c):
    // +0=version(u32), +4..9=inline peer MAC[6], +12=name_len(u32), +16..143=name[128], +168=active(u32).
    const auto *raw = static_cast<const uint8_t *>(payload);
    const uint8_t *peerMac = raw + 4;
    const uint32_t active = readLe32(raw + 168);

    if (active != 0 && validUnicastMac(peerMac) && memcmp(peerMac, localMac_, 6) != 0) {
        if (!ensurePeerInstalled(peerMac, false, true))
            return kIOReturnNoResources;
        if (validUnicastMac(trafficPeer_) && memcmp(trafficPeer_, peerMac, 6) != 0)
            removePeerInstalled(trafficPeer_, false, true);
        memcpy(trafficPeer_, peerMac, 6);
    } else if (active == 0) {
        if (validUnicastMac(peerMac) && memcmp(peerMac, localMac_, 6) != 0)
            removePeerInstalled(peerMac, false, true);
        if (validUnicastMac(trafficPeer_)) {
            removePeerInstalled(trafficPeer_, false, true);
            bzero(trafficPeer_, sizeof(trafficPeer_));
        }
    }
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getPeerTrafficRegistration() const
{
    return vif_ ? 45 : 22;
}

IOReturn AirportLegacyAwdl::setAdvertisers(const void *payload)
{
    if (!payload || !owns_)
        return kIOReturnNotReady;
    // Verified 44-byte advertiser selection in Ventura programChipWithNewMaster @ 0xffffff800211ff72:
    // +0=counter(u16), +2=down(u16), +10=16, +12=16, +16=presence(u8),
    // +20=wireRxTime(BE32), +32=rootMaster[6], +38=syncPeer[6].
    const auto *raw = static_cast<const uint8_t *>(payload);
    const uint8_t *rootMac = raw + 32;
    const uint8_t *peerMac = raw + 38;
    if (!validUnicastMac(rootMac) || !validUnicastMac(peerMac))
        return kIOReturnBadArgument;
    const uint16_t counter = readLe16(raw + 0);
    const uint16_t down = readLe16(raw + 2);
    const uint8_t presence = raw[16];
    const uint32_t wireBe = readBe32(raw + 20);
    if (!RTWAwdl::Election::validPresence(presence))
        return kIOReturnUnsupported;

    const uint64_t now = clockNowUs();
    for (unsigned i = 0; i < 16; ++i) {
        const AdvSample &s = samples_[i];
        if (!s.valid || now < s.receivedUs || now - s.receivedUs > 3000000)
            continue;
        if (uint32_t(s.receivedUs) != wireBe ||
            memcmp(s.peer, peerMac, 6) != 0 ||
            memcmp(s.advertisement.master, rootMac, 6) != 0 ||
            s.advertisement.counter != counter ||
            s.advertisement.down != down ||
            s.advertisement.presence != presence)
            continue;

        const uint64_t elapsed = uint64_t(unsigned(presence) * s.advertisement.period - down) * 1024;
        const int idx = state_.find(s.peer);
        if (idx < 0 || s.receivedUs < elapsed)
            return kIOReturnNotReady;
        auto &peer = state_.peers[idx];
        if (peer.seen <= s.receivedUs || memcmp(peer.advertisement.master, rootMac, 6) != 0) {
            peer.advertisement = s.advertisement;
            peer.seen = s.receivedUs;
            peer.epoch = s.receivedUs - elapsed;
            peer.baseCounter = uint16_t(counter - counter % presence);
        }
        state_.selectNativeParent(s.peer, rootMac);
        state_.elect(now);
        nextPsfUs_ = 0;
        miCounterValid_ = false;
        if (active_) {
            pumpDeadlineUs_ = now + 1;
            rearmTimer();
        }
        return kIOReturnSuccess;
    }
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getElectionParams(void *payload) const
{
    if (!payload)
        return kIOReturnBadArgument;
    auto *raw = static_cast<uint8_t *>(payload);
    bzero(raw, 56);
    const uint32_t ver = APPLE80211_VERSION;
    memcpy(raw + 0, &ver, 4);
    RTWAwdl::Election::put16(raw + 18, uint16_t(electionId_));
    raw[20] = uint8_t(state_.distance);
    memcpy(raw + 22, state_.master, 6);
    RTWAwdl::Election::put32(raw + 28, state_.masterMetric);
    RTWAwdl::Election::put32(raw + 32, state_.metric);
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::setElectionParams(const void *payload)
{
    if (!payload || !owns_)
        return kIOReturnNotReady;
    // Verified 56-byte Ventura layout in programChipWithNewMaster @ 0xffffff800211fd48:
    // +18=election_id(u16), +20=distance(u8), +22..27=master[6], +28=master_metric(u32), +32=self_metric(u32).
    const auto *raw = static_cast<const uint8_t *>(payload);
    const uint16_t elId = readLe16(raw + 18);
    const uint8_t dist = raw[20];
    const uint8_t *masterMac = raw + 22;
    const uint32_t selfMetric = readLe32(raw + 32);
    if (dist > 10 || !validUnicastMac(masterMac))
        return kIOReturnBadArgument;

    electionId_ = elId;
    if (selfMetric != 0) {
        metric_ = selfMetric;
        state_.metric = selfMetric;
    }

    const uint64_t now = clockNowUs();
    if (memcmp(masterMac, localMac_, 6) == 0) {
        state_.setSyncRole(1, localMac_);
        state_.masterMetric = state_.metric;
        state_.clearNativeParent();
    } else {
        uint8_t parentMac[6];
        memcpy(parentMac, masterMac, 6);
        uint64_t newest = 0;
        for (unsigned i = 0; i < 16; ++i) {
            const AdvSample &s = samples_[i];
            if (s.valid && now >= s.receivedUs && now - s.receivedUs <= 3000000 &&
                s.receivedUs >= newest &&
                memcmp(s.advertisement.master, masterMac, 6) == 0) {
                newest = s.receivedUs;
                memcpy(parentMac, s.peer, 6);
            }
        }
        state_.setSyncRole(2, parentMac);
        state_.selectNativeParent(parentMac, masterMac, false);
    }
    state_.elect(now);
    nextPsfUs_ = 0;
    miCounterValid_ = false;
    if (active_ && syncEnabled_) {
        pumpDeadlineUs_ = now + 1;
        rearmTimer();
    }
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::getDeviceCapabilities(void *payload) const
{
    if (!payload || !hal_)
        return kIOReturnBadArgument;
    auto *words = static_cast<uint32_t *>(payload);
    words[0] = APPLE80211_VERSION;
    words[1] = 0;
    words[2] = 10;
    words[3] = hal_->awdlPeerCapacity();
    words[4] = 16;
    return kIOReturnSuccess;
}

IOReturn AirportLegacyAwdl::handleGenericIoctl(int requestNumber, bool isSet, void *payload)
{
    switch (requestNumber) {
    case APPLE80211_IOC_PEER_CACHE_CONTROL: // 143
        return isSet ? setPeerCacheControl(payload) : kIOReturnUnsupported;
    case APPLE80211_IOC_AWDL_OOB_REQUEST: // 149
        return isSet ? setOobRequest(static_cast<const apple80211_awdl_oob_request *>(payload), false)
                     : kIOReturnUnsupported;
    case APPLE80211_IOC_AWDL_OOB_AUTO_REQUEST: // 225
        return isSet ? setOobRequest(static_cast<const apple80211_awdl_oob_request *>(payload), true)
                     : kIOReturnUnsupported;
    case APPLE80211_IOC_AWDL_ELECTION_PARAMS: // 155
        return isSet ? setElectionParams(payload) : getElectionParams(payload);
    case APPLE80211_IOC_AWDL_DEVICE_CAPABILITIES: // 158
        return isSet ? kIOReturnUnsupported : getDeviceCapabilities(payload);
    case APPLE80211_IOC_AWDL_AWDL_ADVERTISERS: // 229
        return isSet ? setAdvertisers(payload) : kIOReturnUnsupported;
    case APPLE80211_IOC_AWDL_ELECTION_ALGORITHM_ENABLED: // 121
    case APPLE80211_IOC_AWDL_MAX_TREE_DEPTH: // 123
    case APPLE80211_IOC_AWDL_GUARD_TIME: // 124
    case APPLE80211_IOC_AWDL_OUI: // 131
    case APPLE80211_IOC_AWDL_TOP_MASTER: // 133
    case APPLE80211_IOC_AWDL_PERIODIC_SYNC_FRAME_PACKET_LIFETIME: // 138
    case APPLE80211_IOC_AWDL_MASTER_MODE_SYNC_FRAME_PERIOD: // 139
    case APPLE80211_IOC_AWDL_STRATEGY: // 148
    case APPLE80211_IOC_AWDL_MAX_NO_MASTER_PERIODS: // 150
    case APPLE80211_IOC_AWDL_SOCIAL_TIME_SLOTS: // 163
    case APPLE80211_IOC_AWDL_OPER_MODE: // 217
    case APPLE80211_IOC_AWDL_ENCRYPTION_TYPE: // 220
    case APPLE80211_IOC_AWDL_ENABLE_ROAMING: // 224
    case APPLE80211_IOC_AWDL_TXCAL_PERIOD: // 226
    case APPLE80211_IOC_AWDL_DFSP_CONFIG: // 262
        if (!isSet && payload) {
            const uint32_t ver = APPLE80211_VERSION;
            memcpy(payload, &ver, sizeof(ver));
        }
        return kIOReturnSuccess;
    default:
        return kIOReturnUnsupported;
    }
}

#else /* __IO80211_TARGET < __MAC_13_0 || defined(AIRPORT_WCL) */

bool AirportLegacyAwdl::initWithController(AirportRTW *, RTWCore *) { return false; }
void AirportLegacyAwdl::free() { super::free(); }
bool AirportLegacyAwdl::hardwareSupported() const { return false; }
IOReturn AirportLegacyAwdl::prepareRadio(const uint8_t[6]) { return kIOReturnUnsupported; }
void AirportLegacyAwdl::bindInterface(IO80211VirtualInterface *) {}
IOReturn AirportLegacyAwdl::open(IO80211VirtualInterface *, const uint8_t[6]) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setEnabled(bool) { return kIOReturnUnsupported; }
void AirportLegacyAwdl::close() {}
bool AirportLegacyAwdl::currentChannel(apple80211_channel &) const { return false; }
void AirportLegacyAwdl::publishDiagnostics(IOService *) const {}
int AirportLegacyAwdl::handleBpfActionOutput(mbuf_t m) { if (m) mbuf_freem(m); return 0; }
void AirportLegacyAwdl::handlePacketTxRequest(IO80211VirtualInterface *, uint32_t) {}
UInt32 AirportLegacyAwdl::handleVirtualOutputPacket(mbuf_t m, IO80211VirtualInterface *) { if (m) mbuf_freem(m); return kIOReturnOutputDropped; }
IOReturn AirportLegacyAwdl::getSyncEnabled(apple80211_awdl_sync_enabled *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setSyncEnabled(const apple80211_awdl_sync_enabled *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getSyncFrameTemplate(apple80211_awdl_sync_frame_template *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setSyncFrameTemplate(const apple80211_awdl_sync_frame_template *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getBssid(apple80211_awdl_bssid *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setBssid(const apple80211_awdl_bssid *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getElectionId(apple80211_awdl_election_id *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setElectionId(const apple80211_awdl_election_id *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getElectionMetric(apple80211_awdl_election_metric *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setElectionMetric(const apple80211_awdl_election_metric *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getMasterChannel(apple80211_awdl_master_channel *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setMasterChannel(const apple80211_awdl_master_channel *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getSecondaryMasterChannel(apple80211_awdl_secondary_master_channel *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setSecondaryMasterChannel(const apple80211_awdl_secondary_master_channel *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getMinRate(apple80211_awdl_min_rate *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setMinRate(const apple80211_awdl_min_rate *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getRssiThresholds(apple80211_awdl_election_rssi_thresholds *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setRssiThresholds(const apple80211_awdl_election_rssi_thresholds *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getChannelSequence(apple80211_awdl_sync_channel_sequence *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setChannelSequence(const apple80211_awdl_sync_channel_sequence *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getPresenceMode(apple80211_awdl_presence_mode *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setPresenceMode(const apple80211_awdl_presence_mode *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getExtensionParams(apple80211_awdl_extension_state_machine_parameter *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setExtensionParams(const apple80211_awdl_extension_state_machine_parameter *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getSyncState(void *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setSyncState(const void *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getSyncParams(apple80211_awdl_sync_params *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setSyncParams(const apple80211_awdl_sync_params *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getCapabilities(apple80211_awdl_cap *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getAfTxMode(apple80211_awdl_af_tx_mode *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setAfTxMode(const apple80211_awdl_af_tx_mode *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setOobRequest(const apple80211_awdl_oob_request *, bool) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getPeerCacheMaxSize(apple80211_peer_cache_maximum_size *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setPeerCacheControl(const void *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setPeerTrafficRegistration(const void *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getPeerTrafficRegistration() const { return 22; }
IOReturn AirportLegacyAwdl::setAdvertisers(const void *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getElectionParams(void *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::setElectionParams(const void *) { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::getDeviceCapabilities(void *) const { return kIOReturnUnsupported; }
IOReturn AirportLegacyAwdl::handleGenericIoctl(int, bool, void *) { return kIOReturnUnsupported; }
uint64_t AirportLegacyAwdl::SchedulerAdapter::nowUs() const { return 0; }
bool AirportLegacyAwdl::SchedulerAdapter::ready() const { return false; }
bool AirportLegacyAwdl::SchedulerAdapter::channelAllowed(uint8_t) const { return false; }
uint8_t AirportLegacyAwdl::SchedulerAdapter::currentChannel() const { return 0; }
RTWAwdl::WindowDriver::Reservation AirportLegacyAwdl::SchedulerAdapter::reserve(uint8_t, uint32_t) { return Reservation::Rejected; }
bool AirportLegacyAwdl::SchedulerAdapter::restore() { return true; }
bool AirportLegacyAwdl::SchedulerAdapter::wireTime(uint64_t, uint32_t &w) const { w = 0; return false; }
bool AirportLegacyAwdl::SchedulerAdapter::armTimer(uint64_t, uint64_t) { return false; }
void AirportLegacyAwdl::SchedulerAdapter::cancelTimer() {}
bool AirportLegacyAwdl::SchedulerAdapter::windowStart(const RTWAwdl::ScheduledWindow &, uint32_t) { return false; }
bool AirportLegacyAwdl::SchedulerAdapter::windowEnd(const RTWAwdl::ScheduledWindow &, uint32_t) { return false; }

#endif /* !defined(AIRPORT_WCL) && __IO80211_TARGET >= __MAC_13_0 */
