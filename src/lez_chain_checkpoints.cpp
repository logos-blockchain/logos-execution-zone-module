#include "lez_chain_checkpoints.h"

#include <algorithm>
#include <utility>

namespace chain_checkpoints {

namespace {

std::string toHex(const Bytes32& bytes) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (const uint8_t byte : bytes) {
        out.push_back(digits[byte >> 4]);
        out.push_back(digits[byte & 0x0f]);
    }
    return out;
}

bool fromHex(const nlohmann::json& json, Bytes32* out) {
    if (!json.is_string()) {
        return false;
    }
    const std::string& text = json.get_ref<const std::string&>();
    if (text.size() != 64) {
        return false;
    }
    const auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9')
            return c - '0';
        if (c >= 'a' && c <= 'f')
            return c - 'a' + 10;
        return -1;
    };
    for (std::size_t i = 0; i < 32; ++i) {
        const int hi = nibble(text[2 * i]);
        const int lo = nibble(text[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        (*out)[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

// Block ids are stored as decimal strings: JSON numbers lose precision above 2^53 in many hosts.
bool fromDecimal(const nlohmann::json& json, uint64_t* out) {
    if (!json.is_string()) {
        return false;
    }
    const std::string& text = json.get_ref<const std::string&>();
    if (text.empty() || text.size() > 20 || (text.size() > 1 && text[0] == '0')) {
        return false;
    }
    uint64_t value = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') {
            return false;
        }
        const uint64_t digit = static_cast<uint64_t>(c - '0');
        if (value > (UINT64_MAX - digit) / 10) {
            return false;
        }
        value = value * 10 + digit;
    }
    *out = value;
    return true;
}

} // namespace

const char* verdictName(VerdictKind kind) {
    switch (kind) {
    case VerdictKind::Consistent:
        return "consistent";
    case VerdictKind::Recorded:
        return "recorded";
    case VerdictKind::UnverifiedZone:
        return "unverified_zone";
    case VerdictKind::FinalityViolation:
        return "finality_violation";
    case VerdictKind::Unordered:
        return "unsettled";
    }
    return "finality_violation";
}

BlockChange classifyChange(const Observation& before, const Observation& after) {
    if (!before.present && !after.present) {
        return BlockChange::Unchanged;
    }
    if (!after.present) {
        return BlockChange::Orphaned;
    }
    if (!before.present) {
        return BlockChange::Appeared;
    }
    if (before.hash != after.hash) {
        return BlockChange::Replaced;
    }
    if (before.status != ReportedStatus::Finalized && after.status == ReportedStatus::Finalized) {
        return BlockChange::Promoted;
    }
    return BlockChange::Unchanged;
}

const char* blockChangeName(BlockChange change) {
    switch (change) {
    case BlockChange::Unchanged:
        return "unchanged";
    case BlockChange::Promoted:
        return "promoted";
    case BlockChange::Replaced:
        return "replaced";
    case BlockChange::Orphaned:
        return "orphaned";
    case BlockChange::Appeared:
        return "appeared";
    }
    return "unchanged";
}

ChainCheckpoints::ChainCheckpoints(std::size_t max_per_zone) : max_per_zone_(std::max<std::size_t>(max_per_zone, 1)) {}

Verdict ChainCheckpoints::violation(const Zone& zone, std::string reason, std::optional<Checkpoint> recorded) const {
    Verdict verdict;
    verdict.kind = VerdictKind::FinalityViolation;
    verdict.reason = std::move(reason);
    verdict.recorded = recorded;
    verdict.watermark = zone.watermark;
    return verdict;
}

void ChainCheckpoints::record(Zone& zone, uint64_t block_id, const Checkpoint& checkpoint) {
    zone.finalized[block_id] = checkpoint;
    if (!zone.watermark || *zone.watermark < block_id) {
        zone.watermark = block_id;
    }
    while (zone.finalized.size() > max_per_zone_) {
        zone.finalized.erase(zone.finalized.begin());
    }
}

Verdict ChainCheckpoints::observe(const Observation& observation) {
    Verdict verdict;
    if (!observation.zone_verified) {
        verdict.kind = VerdictKind::UnverifiedZone;
        return verdict;
    }
    Zone& zone = zones_[observation.zone_id];
    const bool finalized = observation.status == ReportedStatus::Finalized;

    const auto checkpoint = zone.finalized.find(observation.block_id);
    if (checkpoint != zone.finalized.end()) {
        if (!observation.present) {
            return violation(zone, "finalized_block_absent", checkpoint->second);
        }
        if (observation.hash != checkpoint->second.hash) {
            return violation(zone, "finalized_block_replaced", checkpoint->second);
        }
        if (!finalized) {
            return violation(zone, "finality_regressed", checkpoint->second);
        }
        verdict.watermark = zone.watermark;
        return verdict;
    }

    const bool at_or_below_watermark = zone.watermark && observation.block_id <= *zone.watermark;
    if (at_or_below_watermark && !observation.present) {
        return violation(zone, "finalized_block_absent", std::nullopt);
    }
    if (at_or_below_watermark && !finalized) {
        return violation(zone, "finality_regressed", std::nullopt);
    }
    if (observation.present && finalized) {
        record(zone, observation.block_id, Checkpoint{observation.hash, observation.endpoint_id});
        verdict.kind = VerdictKind::Recorded;
    }
    verdict.watermark = zone.watermark;
    return verdict;
}

Verdict ChainCheckpoints::observeEmptyChain(const Bytes32& zone_id, bool zone_verified, const Bytes32&) {
    Verdict verdict;
    if (!zone_verified) {
        verdict.kind = VerdictKind::UnverifiedZone;
        return verdict;
    }
    const auto zone = zones_.find(zone_id);
    if (zone != zones_.end() && zone->second.watermark) {
        return violation(zone->second, "finalized_chain_emptied", std::nullopt);
    }
    return verdict;
}

std::optional<uint64_t> ChainCheckpoints::watermark(const Bytes32& zone_id) const {
    const auto zone = zones_.find(zone_id);
    return zone == zones_.end() ? std::nullopt : zone->second.watermark;
}

uint64_t ChainCheckpoints::reorgFloor(const Bytes32& zone_id) const {
    const std::optional<uint64_t> mark = watermark(zone_id);
    if (!mark) {
        return 1;
    }
    return *mark == UINT64_MAX ? UINT64_MAX : *mark + 1;
}

std::size_t ChainCheckpoints::checkpointCount(const Bytes32& zone_id) const {
    const auto zone = zones_.find(zone_id);
    return zone == zones_.end() ? 0 : zone->second.finalized.size();
}

void ChainCheckpoints::forgetZone(const Bytes32& zone_id) {
    zones_.erase(zone_id);
}

nlohmann::json ChainCheckpoints::toJson() const {
    nlohmann::json zones = nlohmann::json::array();
    for (const auto& [zone_id, zone] : zones_) {
        nlohmann::json checkpoints = nlohmann::json::array();
        for (const auto& [block_id, checkpoint] : zone.finalized) {
            checkpoints.push_back({{"block_id", std::to_string(block_id)},
                                   {"hash", toHex(checkpoint.hash)},
                                   {"endpoint_id", toHex(checkpoint.endpoint_id)}});
        }
        zones.push_back({{"zone_id", toHex(zone_id)},
                         {"watermark", zone.watermark ? nlohmann::json(std::to_string(*zone.watermark))
                                                      : nlohmann::json(nullptr)},
                         {"checkpoints", checkpoints}});
    }
    return {{"version", 1}, {"zones", zones}};
}

std::optional<ChainCheckpoints> ChainCheckpoints::fromJson(const nlohmann::json& json, std::size_t max_per_zone) {
    if (!json.is_object() || !json.contains("version") || json["version"] != 1 || !json.contains("zones") ||
        !json["zones"].is_array()) {
        return std::nullopt;
    }
    ChainCheckpoints restored(max_per_zone);
    for (const auto& entry : json["zones"]) {
        Bytes32 zone_id{};
        if (!entry.is_object() || !entry.contains("zone_id") || !fromHex(entry["zone_id"], &zone_id) ||
            !entry.contains("watermark") || !entry.contains("checkpoints") || !entry["checkpoints"].is_array()) {
            return std::nullopt;
        }
        if (restored.zones_.count(zone_id) != 0) {
            return std::nullopt;
        }
        Zone zone;
        if (!entry["watermark"].is_null()) {
            uint64_t watermark = 0;
            if (!fromDecimal(entry["watermark"], &watermark)) {
                return std::nullopt;
            }
            zone.watermark = watermark;
        }
        for (const auto& item : entry["checkpoints"]) {
            uint64_t block_id = 0;
            Checkpoint checkpoint;
            if (!item.is_object() || !item.contains("block_id") || !fromDecimal(item["block_id"], &block_id) ||
                !item.contains("hash") || !fromHex(item["hash"], &checkpoint.hash) || !item.contains("endpoint_id") ||
                !fromHex(item["endpoint_id"], &checkpoint.endpoint_id) || zone.finalized.count(block_id) != 0 ||
                !zone.watermark || block_id > *zone.watermark) {
                return std::nullopt;
            }
            zone.finalized[block_id] = checkpoint;
        }
        while (zone.finalized.size() > restored.max_per_zone_) {
            zone.finalized.erase(zone.finalized.begin());
        }
        restored.zones_[zone_id] = std::move(zone);
    }
    return restored;
}

uint64_t OrderedChainCheckpoints::beginObservation() {
    std::lock_guard<std::mutex> lock(mutex);
    return finalizationGeneration;
}

chain_checkpoints::Verdict OrderedChainCheckpoints::observe(const chain_checkpoints::Observation& observation,
                                                       uint64_t started_generation) {
    std::lock_guard<std::mutex> lock(mutex);
    auto verdict = checkpoints.observe(observation);
    if (verdict.kind == chain_checkpoints::VerdictKind::Recorded) {
        ++finalizationGeneration;
    } else if (verdict.kind == chain_checkpoints::VerdictKind::FinalityViolation &&
               started_generation != finalizationGeneration &&
               !(verdict.reason == "finalized_block_replaced" &&
                 observation.status == chain_checkpoints::ReportedStatus::Finalized)) {
        // A pending/absent answer may predate the finalized answer that arrived
        // while this lookup was in flight. Keep the checkpoint, discard neither.
        verdict.kind = chain_checkpoints::VerdictKind::Unordered;
        verdict.reason.clear();
        verdict.recorded.reset();
    }
    return verdict;
}

chain_checkpoints::Verdict OrderedChainCheckpoints::observeEmptyChain(const chain_checkpoints::Bytes32& zone_id,
                                                            bool zone_verified,
                                                            const chain_checkpoints::Bytes32& endpoint_id,
                                                            uint64_t started_generation) {
    std::lock_guard<std::mutex> lock(mutex);
    auto verdict = checkpoints.observeEmptyChain(zone_id, zone_verified, endpoint_id);
    if (verdict.kind == chain_checkpoints::VerdictKind::FinalityViolation &&
        started_generation != finalizationGeneration) {
        verdict.kind = chain_checkpoints::VerdictKind::Unordered;
        verdict.reason.clear();
        verdict.recorded.reset();
    }
    return verdict;
}

} // namespace chain_checkpoints
