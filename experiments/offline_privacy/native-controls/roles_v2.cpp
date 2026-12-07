#include "wallet.hpp"
#include "carrier.hpp"

#include <algorithm>
#include <array>
#include <iostream>
#include <set>
#include <stdexcept>

using namespace sparkpq::native_bloom;
namespace w = sparkpq::native_bloom::wallet;
namespace pc = sparkpq::native_bloom::carrier;

static void require(bool ok, const char* label) {
    if (!ok) throw std::runtime_error(label);
}

struct Trial {
    Seed anchor;
    Input input;
    Bytes wire;
};

static Trial authorize(const OfflineSuite& suite, const Seed& chain,
                       const std::vector<Coin>& minted, const Owned& owned,
                       std::size_t count, std::size_t start, std::size_t position, int scenario) {
    constexpr Amount value = 12345678;
    const Amount fee = 1000 + static_cast<Amount>(scenario);
    pc::State before;
    for (std::size_t i = 0; i < count; ++i)
        before.coins.push_back({minted[i].key, minted[i].commitment, {1}});
    before.value = count * value;
    const auto cover = std::vector<Coin>(before.coins.begin() + start, before.coins.begin() + start + 64);
    require(cover.at(position - start).key == owned.coin.key, "selected receiver key");
    auto refresh = suite.values().blind(value, w::new_root());
    pc::Context context{chain, {w::new_root()}, 0, false};
    SpendPQ spend;
    spend.anchor = pc::root(chain, before, 2);
    spend.cover_start = start;
    spend.cover_count = 64;
    spend.fee = fee;
    spend.inputs = {{suite.tag(owned.secret), suite.values().commit(refresh), {}}};
    spend.exits = {{value - fee, {0x51, static_cast<uint8_t>(scenario)}}};
    pc::Transition tx{before, spend, 2};
    const auto bound = pc::message(context, tx);
    auto& input = spend.inputs.front();
    input.proof = suite.sign_member(cover, {position - start, owned, refresh}, input, bound, w::new_root());
    spend.value_proof = suite.values().prove_values({input.refreshed}, {}, 0, value, {refresh}, bound, w::new_root());
    tx.op = spend;
    const auto wire = pc::encode(tx);
    const auto decoded = pc::decode(wire);
    const auto after = pc::apply(suite, context, decoded);
    require(after.tags.contains(input.tag) && after.value == before.value - value,
            "decoded independent offline-v2 transition");
    return {spend.anchor, input, wire};
}

int main() {
    try {
        constexpr std::size_t wallets = 3, count = 65;
        constexpr Amount value = 12345678;
        const auto chain = w::new_root();
        const OfflineSuite suite(pc::setup_seed(chain, 2));
        std::array<w::Root, wallets> masters;
        std::array<Bytes, wallets> address_bytes;
        for (std::size_t who = 0; who < wallets; ++who) {
            masters[who] = w::new_root();
            w::OfflineWallet wallet(masters[who], chain, suite);
            address_bytes[who] = w::encode_offline_address(wallet.address());
        }
        std::vector<Coin> coins;
        std::set<Bytes> sealed;
        std::set<Coeffs> one_time_keys;
        for (std::size_t i = 0; i < count; ++i) {
            const auto address = w::decode_offline_address(address_bytes[i % wallets]);
            auto receipt = w::pay_offline(suite, chain, address, value);
            require(receipt.coin.note.size() == 1317, "uniform note shape");
            sealed.insert(receipt.coin.note);
            one_time_keys.insert(receipt.coin.key);
            coins.push_back(std::move(receipt.coin));
        }
        require(one_time_keys.size() == count && sealed.size() == count, "distinct minted notes and keys");
        std::array<std::size_t, wallets> hits{};
        std::set<Coeffs> tags;
        std::optional<Owned> first, second;
        for (std::size_t who = 0; who < wallets; ++who) {
            w::OfflineWallet restored(masters[who], chain, suite);
            require(w::encode_offline_address(restored.address()) == address_bytes[who], "address restored");
            const auto view = restored.view();
            for (std::size_t i = 0; i < count; ++i) {
                auto scanned = w::scan_offline(suite, view, coins[i]);
                auto owned = restored.recover(coins[i]);
                require(bool(scanned) == (i % wallets == who) && bool(owned) == bool(scanned), "scan result");
                if (!owned) continue;
                ++hits[who];
                require(scanned->opening.amount == value && owned->opening.amount == value, "restored amount");
                require(suite.public_key(owned->secret) == coins[i].key, "note key");
                auto tag = suite.tag(owned->secret);
                require(tags.insert(tag).second, "unique tag among honest payments");
                if (i == 12) first = std::move(*owned);
                if (i == 15) second = std::move(*owned);
            }
        }
        require(first && second && tags.size() == count, "selected two notes from one receiver");
        std::cout << "wallets=3 offline_payments=65 equal_amounts=true owned_counts=" << hits[0] << "," << hits[1] << "," << hits[2]
                  << " incoming_view_trials=195 full_wallet_trials=195 distinct_keys=" << one_time_keys.size()
                  << " distinct_notes=" << sealed.size() << " distinct_recipient_tags=" << tags.size() << std::endl;
        const auto base = authorize(suite, chain, coins, *first, 64, 0, 12, 1);
        const auto new_root = authorize(suite, chain, coins, *first, 65, 1, 12, 2);
        const auto other = authorize(suite, chain, coins, *second, 65, 1, 15, 3);
        require(base.anchor != new_root.anchor && base.wire != new_root.wire &&
                base.input.proof != new_root.input.proof && base.input.tag == new_root.input.tag, "nullifier under changed root and context");
        require(new_root.input.tag != other.input.tag && new_root.anchor == other.anchor, "distinct notes at same receiver");
        std::cout << "independent_valid_carrier_spends=3 cover_size=64 snapshots=64,65"
                     " two_proofs_same_coin_same_tag=true distinct_coin_same_address_distinct_tag=true"
                     " changed_anchor_cover_fee_destination_opening_and_proof_randomness=true" << std::endl;
    } catch (const std::exception& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
