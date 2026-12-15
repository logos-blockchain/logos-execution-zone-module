#ifndef MOCK_CORE_FFI_CAPTURE_H
#define MOCK_CORE_FFI_CAPTURE_H

// LogosCMockStore (logos_clib_mock.h) only lets tests control return values, not
// inspect call arguments. The transfer_shielded/transfer_private identifier logic
// needs the latter, so capture the relevant args here in plain static storage.

#include <atomic>
#include <cstdint>
#include <string>
#include <vector>

extern "C" {
#include <core_ffi.h>
}

namespace MockWalletFfiCapture {

extern uint8_t lastTransferShieldedIdentifier[32];
extern uint8_t lastTransferPrivateIdentifier[32];

// Last generic transaction's arguments. Pointers inside are only valid during the call.
extern std::vector<FfiAccountMention> lastMentions;
// Each last mention's viewing public key bytes, copied while the call's pointers were valid.
extern std::vector<std::vector<uint8_t>> lastViewingPublicKeys;
extern FfiBytes32 lastSelfAccountId;
extern std::vector<FfiDependency> lastPrograms;

// Last sequencer setup/start's home and JSON args, copied while the call's pointers were valid;
// empty for a null one.
extern std::string lastSequencerHome;
extern std::string lastSequencerJson;

// The wallet's sticky fee settings: as they are now, and as they were when the last send ran.
struct FeeSettings {
    bool dry_run = false;
    bool allow_revert = false;
    bool has_fee_params = false;
    FfiFeeParams fee_params{};
};
// While set, sequencer_ffi_start_sequencer does not return.
extern std::atomic<bool> holdSequencerStart;
extern std::atomic<int> sequencerStartsFinished;
extern std::atomic<int> sequencerStops;

// Remote lookups: the next answers, the last hash asked about, and how many transactions handed
// out by wallet_ffi_get_transaction are not yet released. Tests set the answers they need.
extern FfiTransactionReceiptLookup nextReceiptLookup;
extern bool nextTransactionFound;
extern uint64_t nextTransactionBlockId;
extern uint8_t lastLookupHash[32];
extern int liveLookupTransactions;

// T32-U2 chain lookups: the next answers, what was asked, and how many blocks handed out by
// wallet_ffi_get_block are not yet released. Tests set the answers they need.
struct MockBlockSpec {
    uint64_t block_id = 0;
    uint8_t hash_byte = 0;
    uint64_t timestamp = 0;
    FfiBedrockStatus status = FfiBedrockStatus_Pending;
    // One per transaction; the receipts are the first roles.size() - 2.
    std::vector<FfiTransactionRole> roles;
    std::vector<FfiTransactionReceipt> receipts;
};
extern FfiChainHead nextChainHead;
extern FfiBlockHeaderLookup nextHeaderLookup;
// Two fixed replies for a barrier-controlled overlapping header lookup test.
extern std::atomic<bool> concurrentHeaderReplies;
extern std::atomic<bool> firstHeaderEntered;
extern std::atomic<bool> releaseFirstHeader;
extern std::atomic<int> concurrentHeaderCalls;
extern FfiBlockHeaderLookup firstHeaderReply;
extern FfiBlockHeaderLookup secondHeaderReply;
extern bool nextBlockFound;
extern MockBlockSpec nextBlock;
extern FfiChainProvenance nextProvenance;
extern FfiTransactionInclusion nextInclusion;
// Reported with an InconsistentResponse (30) return code.
extern FfiChainViolation nextViolation;
extern uint64_t lastChainBlockId;
extern uint64_t lastChainDeadlineMs;
extern int liveBlockLookups;
// Fills `out` as a successful wallet_ffi_get_block would, from nextBlock.
void fillMockBlockLookup(FfiBlockLookup* out);

extern FeeSettings feeSettings;
extern FeeSettings feeSettingsAtLastSend;

} // namespace MockWalletFfiCapture

#endif // MOCK_CORE_FFI_CAPTURE_H
