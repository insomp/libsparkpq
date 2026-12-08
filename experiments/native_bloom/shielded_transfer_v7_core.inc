// Joint payment coordinator. All membership, balance and signer responses
// bind the same terminal challenge under the selected suite's domain.
namespace {
Bytes device_request(size_t position, const Seed& base, const AuthKeys& keys, const Seed& mask) {
    Writer writer;
    writer.header(request_magic);
    writer.number(position, 1);
    writer.raw(base);
    for (const auto& key : keys) writer.key(key);
    writer.raw(mask);
    return std::move(writer.data);
}

bool check_response(const OfflineSuite& suite, const Transfer& tx, const Seed& base,
                    const values::Commitments& amounts, size_t position) {
    const size_t index = position - 1;
    const auto& body = tx.responses.at(index);
    if (body.empty() || body.size() > response_caps.at(index)) return false;
    if (index == 0) {
#ifdef SPARKPQ_TRANSFER_V8
        return values::verify_balance(base, tx.fee_asset, tx.fee, amounts, body);
#else
        return values::verify_balance(base, tx.fee, amounts, body);
#endif
    }
    return th::verify_approval(suite, tx.auth_keys[index - 1], base, body);
}

void check_witnesses(const OfflineSuite& suite, const Transfer& tx,
                     const std::vector<FundedCoin>& real, size_t count, const Devices& devices,
                     const Witnesses& witnesses, const OutputOpenings& outputs,
                     const values::Commitments& amounts, values::Openings& openings) {
    for (size_t i = 0; i < outputs.size(); ++i) {
        require(values::commit(outputs[i]) == amounts[i + witnesses.size()],
                "shielded output opening mismatch");
        openings[i + witnesses.size()] = outputs[i];
    }
    for (size_t i = 0; i < witnesses.size(); ++i) {
        const auto& w = witnesses[i];
        require(w.index < real.size() && w.index < count, "funded input index");
        require(values::commit(w.refreshed) == tx.refreshed[i], "wrong refreshed opening");
        openings[i] = w.refreshed;
        const auto& note = real[w.index];
#ifdef SPARKPQ_TRANSFER_V8
        require(w.masks.slots[0] != w.masks.slots[1], "two distinct funded device roles required");
#endif
        for (size_t j = 0; j < tx.auth_keys.size(); ++j) {
            require(w.masks.auth_masks[j] == devices.auth_masks[j] &&
                    w.masks.slots[j] < note.roles.size(), "mismatched device and membership masks");
            const auto left = suite.diversify(note.roles[w.masks.slots[j]], devices.auth_masks[j]);
            auto right = suite.diversify(tx.auth_keys[j], w.masks.note_masks[j]);
            right = suite.diversify(right, w.address_masks[j]);
            require(left == right, "requested device does not control this funded note role");
        }
    }
}
} // namespace

void run_device(const Seed& chain, const std::filesystem::path& directory) {
    auto raw = packed_device::receive(STDIN_FILENO);
    Wipe wipe_request{raw};
    Reader request{raw};
    request.header(request_magic);
    const size_t position = request.number(1);
    require(position < 2, "shielded device slot");
    const auto base = request.seed();
    require(read_seed(directory / ("shielded-approved-" + hex(base))) == base,
            "unapproved shielded intent");
    const AuthKeys keys{request.key(), request.key()};
    require(keys[0] != keys[1], "duplicate role key");
    auto mask = request.seed();
    Wipe wipe_mask{mask};
    request.end();

    OfflineSuite suite(wallet::shielded_wallet_domain(chain));
    auto secret = read_seed(directory / "master.seed");
    Wipe wipe_seed{secret};
    auto key = suite.master(secret);
    Wipe wipe_key{key.sk.s};
    auto exchange = [](const Seed& local) {
        packed_device::send(STDOUT_FILENO, Bytes(local.begin(), local.end()));
        const auto packet = packed_device::receive(STDIN_FILENO);
        Reader reader{packet};
        joint::Commitments commitments{};
        for (auto& digest : commitments) digest = reader.seed();
        reader.end();
        return commitments;
    };
    Bytes response;
    try {
        response = joint::prove_part(position + 2, base, exchange, [&] {
            return th::approve(suite, key.sk, mask, keys[position], base, fresh_seed());
        });
    } catch (const bloom::joint::Retry&) {
        // An empty response aborts the whole attempt, including all other lanes.
    }
    packed_device::send(STDOUT_FILENO, response);
}

Stats prove_benchmark(const OfflineSuite& suite, const Context& ctx, const std::vector<FundedCoin>& real,
                      size_t count, const Seed& headers, const RingFor& ring_for, Transfer& tx,
                      const Witnesses& witnesses, const OutputOpenings& outputs, const Devices& devices) {
    check_suite(suite, ctx);
    different_note_keys(real, tx);
    const auto base = intent(ctx, count, headers, tx);
    require(!std::filesystem::equivalent(devices.directories[0], devices.directories[1]),
            "two independent device directories required");
    const auto amounts = commitments(tx);
    values::Openings openings{};
    check_witnesses(suite, tx, real, count, devices, witnesses, outputs, amounts, openings);
    auto first_request = device_request(0, base, tx.auth_keys, devices.auth_masks[0]);
    auto second_request = device_request(1, base, tx.auth_keys, devices.auth_masks[1]);
    Wipe wipe_first{first_request};
    Wipe wipe_second{second_request};

    const auto start = Clock::now();
#ifdef SPARKPQ_TRANSFER_V8
    const auto ring = ring_for(tx.refreshed[0], tx.auth_keys);
#else
    const auto ring = ring_for(Commitment{}, tx.auth_keys);
#endif
    const auto network = hex(ctx.chain);
    Stats stats;
    for (;;) {
        require(++stats.joint_attempts <= 4096, "shielded signer retry limit");
        packed_device::Worker first(network, devices.directories[0], devices.executable, worker_command);
        packed_device::Worker second(network, devices.directories[1], devices.executable, worker_command);
        first.write(first_request);
        second.write(second_request);
        const std::array<Seed, 2> remote{receive_seed(first), receive_seed(second)};
        Seed local_membership_precommit{};
        auto publish = [&](const joint::Commitments& all) {
            local_membership_precommit = all[0];
            Writer writer;
            for (const auto& digest : all) writer.raw(digest);
            first.write(writer.data);
            second.write(writer.data);
        };
        try {
            auto local = joint::prove_local(base, remote, [&](const joint::Terminal& terminal) {
#ifdef SPARKPQ_TRANSFER_V8
                const auto& w = witnesses[0];
                return membership::prove(suite, ring, headers, count, real.at(w.index), tx.nullifiers[0],
                                         tx.refreshed[0], tx.auth_keys, w, base, fresh_seed(), terminal);
#else
                return membership::prove(suite, ring, headers, count, real, tx.nullifiers, tx.refreshed,
                                         tx.auth_keys, witnesses, base, fresh_seed(), terminal);
#endif
            }, [&] {
#ifdef SPARKPQ_TRANSFER_V8
                return values::prove_balance(base, tx.fee_asset, tx.fee, amounts, openings, fresh_seed());
#else
                return values::prove_balance(base, tx.fee, amounts, openings, fresh_seed());
#endif
            }, publish);
            auto first_response = first.read();
            auto second_response = second.read();
            first.finish();
            second.finish();
            if (first_response.empty() || second_response.empty()) throw bloom::joint::Retry();
            Transfer result = tx;
            result.membership = std::move(local.member);
            result.common = local.common;
            result.responses = {std::move(local.balance), std::move(first_response), std::move(second_response)};
            // Recheck the untrusted device responses and the joint challenge before
            // releasing a frame. Our own terminal precommitment is already known.
            const bool accepted = joint::verify(base, result.common, [&](Seed& recovered) {
                recovered = local_membership_precommit;
                return true;
            }, [&](size_t position) {
                return check_response(suite, result, base, amounts, position);
            });
            require(accepted, "invalid shared payment response from signing round");
            (void)encode(result);
            tx = std::move(result);
            break;
        } catch (const bloom::joint::Retry&) {
            // Both subprocesses and all masks from this attempt expire before any new precommitment.
        }
    }
    stats.joint_ms = std::chrono::duration<double, std::milli>(Clock::now() - start).count();
    return stats;
}

Stats prove(const OfflineSuite& suite, const Context& ctx, const std::vector<FundedCoin>& ledger,
            Transfer& tx, const Witnesses& witnesses, const OutputOpenings& outputs, const Devices& devices) {
    return prove_benchmark(suite, ctx, ledger, ledger.size(), member::header_digest(ledger),
        [&](const Commitment& c, const AuthKeys& a) { return member::ring(ledger, c, a); },
        tx, witnesses, outputs, devices);
}

bool verify_benchmark(const OfflineSuite& suite, const Context& ctx, size_t count, const Seed& headers,
                      const RingFor& ring_for, const Transfer& tx) {
    try {
        check_suite(suite, ctx);
        const auto base = intent(ctx, count, headers, tx);
        const auto amounts = commitments(tx);
        return joint::verify(base, tx.common, [&](Seed& precommit) {
            if (tx.membership.empty() || tx.membership.size() > membership_max) return false;
#ifdef SPARKPQ_TRANSFER_V8
            const auto ring = ring_for(tx.refreshed[0], tx.auth_keys);
            return membership::verify(suite, ring, headers, count, tx.nullifiers[0], tx.refreshed[0],
                                      tx.auth_keys, base, tx.membership, tx.common, precommit);
#else
            const auto ring = ring_for(Commitment{}, tx.auth_keys);
            return membership::verify(suite, ring, headers, count, tx.nullifiers, tx.refreshed,
                                      tx.auth_keys, base, tx.membership, tx.common, precommit);
#endif
        }, [&](size_t position) {
            return check_response(suite, tx, base, amounts, position);
        });
    } catch (const std::exception&) {
        return false;
    }
}

bool verify(const OfflineSuite& suite, const Context& ctx, const std::vector<FundedCoin>& ledger,
            const Transfer& tx) {
    try {
        different_note_keys(ledger, tx);
        return verify_benchmark(suite, ctx, ledger.size(), member::header_digest(ledger),
            [&](const Commitment& c, const AuthKeys& a) { return member::ring(ledger, c, a); }, tx);
    } catch (const std::exception&) {
        return false;
    }
}
