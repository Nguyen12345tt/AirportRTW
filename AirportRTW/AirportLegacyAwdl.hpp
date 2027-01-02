/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
#ifndef AIRPORTRTW_LEGACY_AWDL_HPP
#define AIRPORTRTW_LEGACY_AWDL_HPP

#include <libkern/c++/OSObject.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOInterruptEventSource.h>
#include <IOKit/IOLocks.h>
#include <sys/kpi_mbuf.h>

#include "Apple80211.h"
#include "../rtw/RTWCore.hpp"
#include <AWDL/RTWAwdlElection.hpp>
#include <AWDL/RTWAwdlWindowScheduler.hpp>
#include <AWDL/RTWAwdlTxTemplate.hpp>
#include <AWDL/RTWAwdlData.hpp>
#include <AWDL/RTWAwdlDataReceive.hpp>
#include <AWDL/RTWAwdlDataReplay.hpp>

class AirportRTW;

class AirportLegacyAwdl : public OSObject {
    OSDeclareDefaultStructors(AirportLegacyAwdl)

public:
    static AirportLegacyAwdl *withController(AirportRTW *controller, RTWCore *hal);

    bool initWithController(AirportRTW *controller, RTWCore *hal);
    void free() override;

    bool hardwareSupported() const;

    IOReturn prepareRadio(const uint8_t mac[6]);
    void bindInterface(IO80211VirtualInterface *vif);
    IOReturn open(IO80211VirtualInterface *vif, const uint8_t mac[6]);
    IOReturn setEnabled(bool enabled);
    void close();

    bool isOpen() const { return owns_; }
    bool isEnabled() const { return active_; }
    IO80211VirtualInterface *interface() const { return vif_; }

    bool currentChannel(apple80211_channel &out) const;
    void publishDiagnostics(IOService *service) const;

    // Outbound BPF action frame (72-byte Ventura TX header + vendor action body).
    // Consumes mbuf_t m on all paths.
    int handleBpfActionOutput(mbuf_t m);

    // Outbound Ethernet / 802.3+Apple-SNAP AWDL IPv6 data path from IO80211VirtualInterface.
    void handlePacketTxRequest(IO80211VirtualInterface *vif, uint32_t queueMask);
    UInt32 handleVirtualOutputPacket(mbuf_t m, IO80211VirtualInterface *vif);

    // Legacy Ventura APPLE80211_IOC_AWDL_* & virtual interface ioctls.
    IOReturn getSyncEnabled(apple80211_awdl_sync_enabled *data) const;
    IOReturn setSyncEnabled(const apple80211_awdl_sync_enabled *data);
    IOReturn getSyncFrameTemplate(apple80211_awdl_sync_frame_template *data) const;
    IOReturn setSyncFrameTemplate(const apple80211_awdl_sync_frame_template *data);
    IOReturn getBssid(apple80211_awdl_bssid *data) const;
    IOReturn setBssid(const apple80211_awdl_bssid *data);
    IOReturn getElectionId(apple80211_awdl_election_id *data) const;
    IOReturn setElectionId(const apple80211_awdl_election_id *data);
    IOReturn getElectionMetric(apple80211_awdl_election_metric *data) const;
    IOReturn setElectionMetric(const apple80211_awdl_election_metric *data);
    IOReturn getMasterChannel(apple80211_awdl_master_channel *data) const;
    IOReturn setMasterChannel(const apple80211_awdl_master_channel *data);
    IOReturn getSecondaryMasterChannel(apple80211_awdl_secondary_master_channel *data) const;
    IOReturn setSecondaryMasterChannel(const apple80211_awdl_secondary_master_channel *data);
    IOReturn getMinRate(apple80211_awdl_min_rate *data) const;
    IOReturn setMinRate(const apple80211_awdl_min_rate *data);
    IOReturn getRssiThresholds(apple80211_awdl_election_rssi_thresholds *data) const;
    IOReturn setRssiThresholds(const apple80211_awdl_election_rssi_thresholds *data);
    IOReturn getChannelSequence(apple80211_awdl_sync_channel_sequence *data) const;
    IOReturn setChannelSequence(const apple80211_awdl_sync_channel_sequence *data);
    IOReturn getPresenceMode(apple80211_awdl_presence_mode *data) const;
    IOReturn setPresenceMode(const apple80211_awdl_presence_mode *data);
    IOReturn getExtensionParams(apple80211_awdl_extension_state_machine_parameter *data) const;
    IOReturn setExtensionParams(const apple80211_awdl_extension_state_machine_parameter *data);
    IOReturn getSyncState(void *payload) const;
    IOReturn setSyncState(const void *payload);
    IOReturn getSyncParams(apple80211_awdl_sync_params *data) const;
    IOReturn setSyncParams(const apple80211_awdl_sync_params *data);
    IOReturn getCapabilities(apple80211_awdl_cap *data) const;
    IOReturn getAfTxMode(apple80211_awdl_af_tx_mode *data) const;
    IOReturn setAfTxMode(const apple80211_awdl_af_tx_mode *data);
    IOReturn setOobRequest(const apple80211_awdl_oob_request *data, bool automatic);
    IOReturn getPeerCacheMaxSize(apple80211_peer_cache_maximum_size *data) const;
    IOReturn setPeerCacheControl(const void *payload);
    IOReturn setPeerTrafficRegistration(const void *payload);
    IOReturn getPeerTrafficRegistration() const;
    IOReturn setAdvertisers(const void *payload);
    IOReturn getElectionParams(void *payload) const;
    IOReturn setElectionParams(const void *payload);
    IOReturn getDeviceCapabilities(void *payload) const;
    IOReturn handleGenericIoctl(int requestNumber, bool isSet, void *payload);

private:
    class SchedulerAdapter final : public RTWAwdl::WindowDriver {
    public:
        explicit SchedulerAdapter(AirportLegacyAwdl &owner) : owner_(owner) {}
        uint64_t nowUs() const override;
        bool ready() const override;
        bool channelAllowed(uint8_t channel) const override;
        uint8_t currentChannel() const override;
        Reservation reserve(uint8_t channel, uint32_t durationMs) override;
        bool restore() override;
        bool wireTime(uint64_t hostUs, uint32_t &wireUs) const override;
        bool armTimer(uint64_t deadlineUs, uint64_t nowUs) override;
        void cancelTimer() override;
        bool windowStart(const RTWAwdl::ScheduledWindow &window, uint32_t wireUs) override;
        bool windowEnd(const RTWAwdl::ScheduledWindow &window, uint32_t wireUs) override;
    private:
        AirportLegacyAwdl &owner_;
    };

    struct RxSlot {
        uint8_t bytes[1600];
        uint16_t length;
        int32_t rssi;
        uint16_t frequency;
        uint32_t wireRxTime;
        bool isAction;
    };

    struct ActionTxSlot {
        uint64_t queuedUs;
        uint16_t length;
        uint8_t channel;
        uint8_t dest[6];
        uint8_t frame[1600];
    };

    struct OobTxSlot {
        uint64_t queuedUs;
        uint8_t peer[6];
        RTWAwdl::TxTemplate action;
    };

    struct DataTxSlot {
        uint64_t queuedUs;
        uint16_t length;
        uint8_t bytes[14 + RTWAwdl::DataCodec::mtu];
    };

    struct PeerSlot {
        uint8_t address[6];
        bool used;
        bool installed;
        bool cached;
        bool traffic;
        RTWAwdl::DataReplayWindow windows[17];
    };

    struct AdvSample {
        RTWAwdl::Election::Advertisement advertisement;
        uint64_t receivedUs;
        uint8_t peer[6];
        bool valid;
    };

    static void onTimerFired(OSObject *owner, IOTimerEventSource *sender);
    static void onRxInterrupt(OSObject *owner, IOInterruptEventSource *sender, int count);
    static void onRadioReceive(OSObject *owner, const uint8_t *frame, size_t length,
                               const RTWAwdl::ReceiveMetadata &meta);

    void serviceTimer();
    void drainRx();
    void deliverActionToFamily(const RxSlot &slot, uint64_t now);
    void deliverDataToFamily(const RxSlot &slot, uint64_t now);
    void serviceTransmit();
    bool startWhenAuthorized();
    bool radioReady() const;
    bool rearmTimer();
    int findPeer(const uint8_t mac[6]) const;
    bool ensurePeerInstalled(const uint8_t mac[6], bool markCached, bool markTraffic);
    void removePeerInstalled(const uint8_t mac[6], bool clearCached, bool clearTraffic);
    void clearAllPeers();
    void clearQueues();
    bool enqueueEthernetOrSnapData(const uint8_t *raw, size_t rawLen);
    bool sanitizeTemplateTlvs(const uint8_t *in, size_t inLen, uint8_t *out, size_t outCap,
                              size_t &outLen) const;

    static uint64_t clockNowUs();
    static uint16_t frequencyForChannel(uint8_t channel);
    static uint8_t channelForFrequency(uint16_t frequency);
    static void describeChannel(uint8_t number, apple80211_channel &out);
    static uint8_t decodeLegacyChanspec(uint16_t flags);
    static uint16_t encodeLegacyChanspec(uint8_t channel);
    bool channelNumberAllowed(uint8_t channel) const;

    AirportRTW *controller_ {nullptr};
    RTWCore *hal_ {nullptr};
    IOWorkLoop *workLoop_ {nullptr};
    IO80211VirtualInterface *vif_ {nullptr};
    IOTimerEventSource *windowTimer_ {nullptr};
    IOInterruptEventSource *rxInterrupt_ {nullptr};
    IOSimpleLock *rxLock_ {nullptr};

    SchedulerAdapter adapter_ {*this};
    RTWAwdl::Election::State state_ {};
    RTWAwdl::WindowScheduler scheduler_ {state_, adapter_};
    RTWAwdl::DataReceive *dataReceive_ {nullptr};

    static constexpr unsigned kRxCapacity = 32;
    RxSlot *rxRing_ {nullptr};
    unsigned rxHead_ {0};
    unsigned rxCount_ {0};

    static constexpr unsigned kActionTxCapacity = 8;
    ActionTxSlot *actionQueue_ {nullptr};
    unsigned actionHead_ {0};
    unsigned actionCount_ {0};

    static constexpr unsigned kOobTxCapacity = 4;
    OobTxSlot oobQueue_[kOobTxCapacity] {};
    unsigned oobHead_ {0};
    unsigned oobCount_ {0};

    static constexpr unsigned kDataTxCapacity = 64;
    DataTxSlot *dataQueue_ {nullptr};
    unsigned dataHead_ {0};
    unsigned dataCount_ {0};

    static constexpr unsigned kMaxPeers = 16;
    PeerSlot peers_[kMaxPeers] {};
    uint8_t trafficPeer_[6] {};

    AdvSample samples_[16] {};
    unsigned sampleNext_ {0};

    RTWAwdl::TxTemplate psfTemplate_;
    RTWAwdl::TxTemplate miTemplate_;
    RTWAwdl::TxTemplate pendingTemplate_;
    uint8_t rawTemplateCopy_[1024] {};
    uint32_t rawTemplateLen_ {0};
    uint8_t tlvFilterBuf_[2048] {};
    uint8_t scratchFrame_[2048] {};

    apple80211_awdl_sync_params syncParams_ {};
    apple80211_awdl_sync_channel_sequence chanSeq_ {};
    apple80211_awdl_election_rssi_thresholds rssiThresholds_ {};
    apple80211_awdl_extension_state_machine_parameter extParams_ {};
    uint8_t syncStateBytes_[24] {};
    int32_t peerRssiThreshold_ {-85};
    uint8_t bssid_[6] {0x00, 0x25, 0x00, 0xff, 0x94, 0x73};
    uint8_t localMac_[6] {};
    uint32_t syncState_ {1};
    uint32_t electionId_ {0};
    uint32_t metric_ {60};
    uint32_t presenceMode_ {4};
    uint16_t masterChannel_ {6};
    uint16_t secondaryMasterChannel_ {149};
    uint32_t afTxMode_ {0};
    bool syncEnabled_ {false};
    bool miActive_ {false};
    bool miCounterValid_ {false};
    uint16_t lastMiEaw_ {0};
    uint64_t miStartUs_ {0};

    uint64_t windowDeadlineUs_ {0};
    uint64_t pumpDeadlineUs_ {0};
    uint64_t nextPsfUs_ {0};
    uint8_t lastPsfChannel_ {0};
    uint32_t pendingQueueMask_ {0};

    bool owns_ {false};
    bool active_ {false};
    bool windowOpen_ {false};
    bool fault_ {false};
    bool servicing_ {false};

    volatile uint64_t windowVisitCount_ {0};
    volatile uint64_t rxActionCount_ {0};
    volatile uint64_t txActionCount_ {0};
    volatile uint64_t rxDataCount_ {0};
    volatile uint64_t txDataCount_ {0};
};

#endif /* AIRPORTRTW_LEGACY_AWDL_HPP */
