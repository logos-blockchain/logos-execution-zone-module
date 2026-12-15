#ifndef LEZ_CHAIN_CHECKPOINTS_H
#define LEZ_CHAIN_CHECKPOINTS_H

// Finalized-block checkpoints for one host process, scoped by verified zone.
//
// Every block a chain lookup returns is an observation. A block the sequencer reports finalized
// is recorded as a checkpoint (its id, hash and the endpoint that reported it) in its zone, and
// the zone's finalized watermark moves up to it. Later observations in the same zone, from any
// endpoint, must agree: a checkpointed block may not change hash, disappear or fall back to
// pending, and nothing at or below the watermark may disappear or fall back to pending. Such a
// disagreement is a finality violation: either endpoint may be the one that is wrong, so neither
// answer replaces the other and the checkpoint is kept.
//
// Checkpoints are keyed by zone, not endpoint, so they survive endpoint changes. An observation
// whose zone the wallet could not verify is neither recorded nor checked: it cannot be placed in
// any zone's history.
//
// "Finalized" here is the sequencer's report, recorded as reported. The checks make endpoints
// consistent with each other over time; they do not prove finality.

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>

#include <nlohmann/json.hpp>

namespace chain_checkpoints {

using Bytes32 = std::array<uint8_t, 32>;

enum class ReportedStatus { Pending, Safe, Finalized };

struct Observation {
    Bytes32 zone_id{};
    // True only when the observation is independently bound to its zone.
    bool zone_verified = false;
    Bytes32 endpoint_id{};
    uint64_t block_id = 0;
    // False: the endpoint reports no block at `block_id`.
    bool present = false;
    Bytes32 hash{};
    ReportedStatus status = ReportedStatus::Pending;
};

enum class VerdictKind {
    // Agrees with every checkpoint; nothing recorded.
    Consistent,
    // A new finalized checkpoint was recorded.
    Recorded,
    // The zone is not verified; nothing checked or recorded.
    UnverifiedZone,
    // Contradicts a checkpoint or the watermark.
    FinalityViolation,
    // A finalized checkpoint was recorded while this observation was in flight;
    // an older pending or absent answer cannot establish a regression.
    Unordered,
};

struct Checkpoint {
    Bytes32 hash{};
    Bytes32 endpoint_id{};
};

struct Verdict {
    VerdictKind kind = VerdictKind::Consistent;
    // For a violation: "finalized_block_replaced", "finalized_block_absent",
    // "finality_regressed" or "finalized_chain_emptied".
    std::string reason;
    // For a violation, the checkpoint contradicted, if the block itself was checkpointed.
    std::optional<Checkpoint> recorded;
    // The zone's finalized watermark after this observation.
    std::optional<uint64_t> watermark;
};

class ChainCheckpoints {
public:
    // Keeps at most `max_per_zone` checkpoints per zone, dropping the lowest ids first; the
    // watermark is kept regardless.
    explicit ChainCheckpoints(std::size_t max_per_zone = 4096);

    Verdict observe(const Observation& observation);

    // The endpoint reports an empty chain.
    Verdict observeEmptyChain(const Bytes32& zone_id, bool zone_verified, const Bytes32& endpoint_id);

    std::optional<uint64_t> watermark(const Bytes32& zone_id) const;
    // The lowest block id a reorganisation can still reach in the zone: one above the watermark,
    // or 1 (genesis) without one. A fork-point search stops here.
    uint64_t reorgFloor(const Bytes32& zone_id) const;
    std::size_t checkpointCount(const Bytes32& zone_id) const;

    // Drops a zone's history: only on an explicit decision (for example, the user accepting a
    // chain restart), never automatically.
    void forgetZone(const Bytes32& zone_id);

    // For a host to persist the history across restarts.
    nlohmann::json toJson() const;
    // Returns nullopt for anything malformed rather than a partial history.
    static std::optional<ChainCheckpoints> fromJson(const nlohmann::json& json, std::size_t max_per_zone = 4096);

private:
    struct Zone {
        std::optional<uint64_t> watermark;
        std::map<uint64_t, Checkpoint> finalized;
    };

    Verdict violation(const Zone& zone, std::string reason, std::optional<Checkpoint> recorded) const;
    void record(Zone& zone, uint64_t block_id, const Checkpoint& checkpoint);

    std::size_t max_per_zone_;
    std::map<Bytes32, Zone> zones_;
};

const char* verdictName(VerdictKind kind);

// How one block id changed between two observations of the same zone: the reorganisation steps
// of the T32-U2 client procedure, for blocks not yet finalized.
enum class BlockChange {
    Unchanged,
    // Same block, now reported finalized.
    Promoted,
    // Another block at the same id.
    Replaced,
    // Was there, now absent: the chain rewound past it.
    Orphaned,
    // Was absent, now there.
    Appeared,
};

BlockChange classifyChange(const Observation& before, const Observation& after);
const char* blockChangeName(BlockChange change);


// Ordering policy for overlapping observations. The caller must
// establish block-to-zone binding independently.
class OrderedChainCheckpoints {
public:
    uint64_t beginObservation();
    Verdict observe(const Observation& observation,
                    uint64_t started_generation);
    Verdict observeEmptyChain(const Bytes32& zone_id,
                              bool zone_verified,
                              const Bytes32& endpoint_id,
                              uint64_t started_generation);

private:
    std::mutex mutex;
    ChainCheckpoints checkpoints;
    uint64_t finalizationGeneration = 0;
};

} // namespace chain_checkpoints

#endif // LEZ_CHAIN_CHECKPOINTS_H
