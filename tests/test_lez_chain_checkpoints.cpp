// T32-U2 finalized checkpoints and the client reorganisation procedure, without any FFI.

#include <logos_test.h>

#include "lez_chain_checkpoints.h"

#include <nlohmann/json.hpp>
#include <future>

using namespace chain_checkpoints;

namespace {

Bytes32 filled(uint8_t byte) {
    Bytes32 out{};
    out.fill(byte);
    return out;
}

const Bytes32 ZONE = filled(0x5a);
const Bytes32 OTHER_ZONE = filled(0x6b);
const Bytes32 ENDPOINT_A = filled(0xa1);
const Bytes32 ENDPOINT_B = filled(0xb2);

Observation seen(uint64_t id, uint8_t hash, ReportedStatus status, const Bytes32& endpoint = ENDPOINT_A,
                 const Bytes32& zone = ZONE, bool verified = true) {
    Observation o;
    o.zone_id = zone;
    o.zone_verified = verified;
    o.endpoint_id = endpoint;
    o.block_id = id;
    o.present = true;
    o.hash = filled(hash);
    o.status = status;
    return o;
}

Observation absentAt(uint64_t id, const Bytes32& endpoint = ENDPOINT_A, const Bytes32& zone = ZONE) {
    Observation o;
    o.zone_id = zone;
    o.zone_verified = true;
    o.endpoint_id = endpoint;
    o.block_id = id;
    o.present = false;
    return o;
}

constexpr auto Pending = ReportedStatus::Pending;
constexpr auto Finalized = ReportedStatus::Finalized;

} // namespace

// R1-R4: changes to blocks not yet finalized are ordinary reorganisation, classified, never
// violations.
LOGOS_TEST(r1_r4_unfinalized_changes_are_classified_not_violations) {
    ChainCheckpoints history;
    LOGOS_ASSERT(history.observe(seen(10, 1, Pending)).kind == VerdictKind::Consistent);
    LOGOS_ASSERT(history.observe(seen(10, 2, Pending)).kind == VerdictKind::Consistent);
    LOGOS_ASSERT(history.observe(absentAt(10)).kind == VerdictKind::Consistent);

    LOGOS_ASSERT(classifyChange(seen(9, 1, Pending), seen(9, 2, Pending)) == BlockChange::Replaced);
    LOGOS_ASSERT(classifyChange(seen(9, 1, Pending), absentAt(9)) == BlockChange::Orphaned);
    LOGOS_ASSERT(classifyChange(absentAt(9), seen(9, 1, Pending)) == BlockChange::Appeared);
    LOGOS_ASSERT(classifyChange(seen(9, 1, Pending), seen(9, 1, Pending)) == BlockChange::Unchanged);
    LOGOS_ASSERT_EQ(std::string(blockChangeName(BlockChange::Replaced)), std::string("replaced"));
}

LOGOS_TEST(r8_promotion_records_a_checkpoint_and_moves_the_watermark) {
    ChainCheckpoints history;
    LOGOS_ASSERT(classifyChange(seen(5, 1, Pending), seen(5, 1, Finalized)) == BlockChange::Promoted);
    const Verdict first = history.observe(seen(5, 1, Finalized));
    LOGOS_ASSERT(first.kind == VerdictKind::Recorded);
    LOGOS_ASSERT_EQ(*first.watermark, static_cast<uint64_t>(5));
    LOGOS_ASSERT(history.observe(seen(5, 1, Finalized)).kind == VerdictKind::Consistent);
    LOGOS_ASSERT(history.observe(seen(3, 9, Finalized)).kind == VerdictKind::Recorded);
    LOGOS_ASSERT_EQ(*history.watermark(ZONE), static_cast<uint64_t>(5));
    LOGOS_ASSERT_EQ(history.checkpointCount(ZONE), static_cast<std::size_t>(2));
}

LOGOS_TEST(r5_finality_regression_is_a_violation) {
    ChainCheckpoints history;
    history.observe(seen(5, 1, Finalized));
    const Verdict verdict = history.observe(seen(5, 1, Pending));
    LOGOS_ASSERT(verdict.kind == VerdictKind::FinalityViolation);
    LOGOS_ASSERT_EQ(verdict.reason, std::string("finality_regressed"));
    // Below the watermark, even a block never checkpointed must stay finalized.
    const Verdict below = history.observe(seen(4, 7, Pending));
    LOGOS_ASSERT(below.kind == VerdictKind::FinalityViolation);
    LOGOS_ASSERT_EQ(below.reason, std::string("finality_regressed"));
}

LOGOS_TEST(r6_a_replaced_or_vanished_finalized_block_is_a_violation_and_never_overwritten) {
    ChainCheckpoints history;
    history.observe(seen(5, 1, Finalized));
    const Verdict replaced = history.observe(seen(5, 2, Finalized));
    LOGOS_ASSERT(replaced.kind == VerdictKind::FinalityViolation);
    LOGOS_ASSERT_EQ(replaced.reason, std::string("finalized_block_replaced"));
    LOGOS_ASSERT(replaced.recorded.has_value());
    LOGOS_ASSERT(replaced.recorded->hash == filled(1));
    // The original checkpoint stands: the first answer still agrees, the second still does not.
    LOGOS_ASSERT(history.observe(seen(5, 1, Finalized)).kind == VerdictKind::Consistent);
    LOGOS_ASSERT(history.observe(seen(5, 2, Finalized)).kind == VerdictKind::FinalityViolation);

    const Verdict vanished = history.observe(absentAt(5));
    LOGOS_ASSERT_EQ(vanished.reason, std::string("finalized_block_absent"));
    LOGOS_ASSERT_EQ(history.observe(absentAt(2)).reason, std::string("finalized_block_absent"));
    LOGOS_ASSERT(history.observe(absentAt(6)).kind == VerdictKind::Consistent);
}

LOGOS_TEST(r7_a_fork_point_search_stops_above_the_watermark) {
    ChainCheckpoints history;
    LOGOS_ASSERT_EQ(history.reorgFloor(ZONE), static_cast<uint64_t>(1));
    history.observe(seen(40, 1, Finalized));
    LOGOS_ASSERT_EQ(history.reorgFloor(ZONE), static_cast<uint64_t>(41));
    history.observe(seen(UINT64_MAX, 1, Finalized));
    LOGOS_ASSERT_EQ(history.reorgFloor(ZONE), UINT64_MAX);
}

// Amendment: checkpoints survive endpoint changes within a zone, and the violation names both.
LOGOS_TEST(e1_checkpoints_survive_an_endpoint_change) {
    ChainCheckpoints history;
    history.observe(seen(8, 1, Finalized, ENDPOINT_A));
    LOGOS_ASSERT(history.observe(seen(8, 1, Finalized, ENDPOINT_B)).kind == VerdictKind::Consistent);
    const Verdict lagging = history.observe(seen(8, 1, Pending, ENDPOINT_B));
    LOGOS_ASSERT(lagging.kind == VerdictKind::FinalityViolation);
    LOGOS_ASSERT(lagging.recorded->endpoint_id == ENDPOINT_A);
    const Verdict forked = history.observe(seen(8, 3, Finalized, ENDPOINT_B));
    LOGOS_ASSERT_EQ(forked.reason, std::string("finalized_block_replaced"));
    // B's answer never replaces A's checkpoint.
    LOGOS_ASSERT(history.observe(seen(8, 1, Finalized, ENDPOINT_B)).kind == VerdictKind::Consistent);
}

LOGOS_TEST(e2_zones_never_share_checkpoints) {
    ChainCheckpoints history;
    history.observe(seen(8, 1, Finalized, ENDPOINT_A, ZONE));
    LOGOS_ASSERT(history.observe(seen(8, 2, Finalized, ENDPOINT_A, OTHER_ZONE)).kind == VerdictKind::Recorded);
    LOGOS_ASSERT(history.observe(seen(3, 2, Pending, ENDPOINT_A, OTHER_ZONE)).kind ==
                 VerdictKind::FinalityViolation);
    LOGOS_ASSERT(history.observe(seen(9, 2, Pending, ENDPOINT_A, ZONE)).kind == VerdictKind::Consistent);
    history.forgetZone(OTHER_ZONE);
    LOGOS_ASSERT(!history.watermark(OTHER_ZONE).has_value());
    LOGOS_ASSERT(history.watermark(ZONE).has_value());
}

LOGOS_TEST(e3_an_unverified_zone_is_neither_recorded_nor_checked) {
    ChainCheckpoints history;
    LOGOS_ASSERT(history.observe(seen(8, 1, Finalized, ENDPOINT_A, ZONE, false)).kind == VerdictKind::UnverifiedZone);
    LOGOS_ASSERT(!history.watermark(ZONE).has_value());
    history.observe(seen(8, 1, Finalized));
    LOGOS_ASSERT(history.observe(seen(8, 2, Pending, ENDPOINT_B, ZONE, false)).kind == VerdictKind::UnverifiedZone);
    LOGOS_ASSERT(history.observe(seen(8, 1, Finalized)).kind == VerdictKind::Consistent);
}

LOGOS_TEST(e4_an_emptied_chain_contradicts_finalized_history) {
    ChainCheckpoints history;
    LOGOS_ASSERT(history.observeEmptyChain(ZONE, true, ENDPOINT_A).kind == VerdictKind::Consistent);
    history.observe(seen(2, 1, Finalized));
    const Verdict emptied = history.observeEmptyChain(ZONE, true, ENDPOINT_B);
    LOGOS_ASSERT_EQ(emptied.reason, std::string("finalized_chain_emptied"));
    LOGOS_ASSERT(history.observeEmptyChain(OTHER_ZONE, true, ENDPOINT_B).kind == VerdictKind::Consistent);
    LOGOS_ASSERT(history.observeEmptyChain(ZONE, false, ENDPOINT_B).kind == VerdictKind::UnverifiedZone);
}

LOGOS_TEST(e5_history_persists_exactly_and_refuses_malformed_input) {
    ChainCheckpoints history(3);
    history.observe(seen(UINT64_MAX - 1, 1, Finalized));
    for (uint64_t id = 1; id <= 5; ++id) {
        history.observe(seen(id, static_cast<uint8_t>(id), Finalized, ENDPOINT_B, OTHER_ZONE));
    }
    LOGOS_ASSERT_EQ(history.checkpointCount(OTHER_ZONE), static_cast<std::size_t>(3));
    const nlohmann::json saved = history.toJson();
    const std::string text = saved.dump();
    LOGOS_ASSERT(text.find("\"18446744073709551614\"") != std::string::npos);

    auto restored = ChainCheckpoints::fromJson(nlohmann::json::parse(text), 3);
    LOGOS_ASSERT(restored.has_value());
    LOGOS_ASSERT_EQ(restored->toJson().dump(), text);
    LOGOS_ASSERT(restored->observe(seen(UINT64_MAX - 1, 2, Finalized)).kind == VerdictKind::FinalityViolation);
    // Evicted checkpoints are still covered by the watermark.
    LOGOS_ASSERT(restored->observe(seen(1, 1, Pending, ENDPOINT_A, OTHER_ZONE)).kind == VerdictKind::FinalityViolation);

    for (const char* bad : {
             R"({})",
             R"({"version":2,"zones":[]})",
             R"({"version":1,"zones":[{"zone_id":"zz","watermark":null,"checkpoints":[]}]})",
             R"({"version":1,"zones":[{"zone_id":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a","watermark":5,"checkpoints":[]}]})",
             R"({"version":1,"zones":[{"zone_id":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a","watermark":"-1","checkpoints":[]}]})",
             R"({"version":1,"zones":[{"zone_id":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a","watermark":"18446744073709551616","checkpoints":[]}]})",
             R"({"version":1,"zones":[{"zone_id":"5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a","watermark":"4","checkpoints":[{"block_id":"5","hash":"0101010101010101010101010101010101010101010101010101010101010101","endpoint_id":"0101010101010101010101010101010101010101010101010101010101010101"}]}]})",
         }) {
        LOGOS_ASSERT(!ChainCheckpoints::fromJson(nlohmann::json::parse(bad)).has_value());
    }
}


LOGOS_TEST(u2_ordered_bound_observations_distinguish_overlap_from_regression) {
    OrderedChainCheckpoints history;
    std::promise<void> entered;
    std::promise<void> resume;
    auto ready = entered.get_future();
    auto release = resume.get_future();

    auto lagging = std::async(std::launch::async, [&] {
        const auto generation = history.beginObservation();
        entered.set_value();
        release.wait();
        return history.observe(seen(20, 0xaa, Pending), generation);
    });

    ready.wait();
    const auto generation = history.beginObservation();
    const auto finalized = history.observe(
        seen(20, 0xaa, Finalized, ENDPOINT_B), generation);
    resume.set_value();
    const auto overlap = lagging.get();

    LOGOS_ASSERT(finalized.kind == VerdictKind::Recorded);
    LOGOS_ASSERT(overlap.kind == VerdictKind::Unordered);

    const auto later = history.beginObservation();
    const auto regression = history.observe(seen(20, 0xaa, Pending), later);
    LOGOS_ASSERT(regression.kind == VerdictKind::FinalityViolation);
    LOGOS_ASSERT_EQ(regression.reason, std::string("finality_regressed"));

    const auto conflict = history.observe(
        seen(20, 0xbb, Finalized, ENDPOINT_A), generation);
    LOGOS_ASSERT(conflict.kind == VerdictKind::FinalityViolation);
    LOGOS_ASSERT_EQ(conflict.reason, std::string("finalized_block_replaced"));
    LOGOS_ASSERT(conflict.recorded.has_value());
    LOGOS_ASSERT(conflict.recorded->hash == filled(0xaa));
    LOGOS_ASSERT(conflict.recorded->endpoint_id == ENDPOINT_B);
}
