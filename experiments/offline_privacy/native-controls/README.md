# Offline receipt and spend conformance

This directory tests two research suites separately. It contains honest authorized transactions and saved test output. It does not contain wallet seeds, private keys, incoming view keys or decrypted note openings.

## Offline v2 on the FiroPQ pinned library

The native tests used library df4f670738000db55d24d949bcb6371dedebcb04. Both the local FiroPQ checkout 8e024fb24704863fbdf1a38173ae9993425995dc and the published FiroPQ revision 577bfea4b8ffdfb55d23c3466908a8558b59ec85 pin that library. The native offline-v2 receive path uses ML-KEM-768, separate derived keys for the output mask and AES-256-GCM note, and keyed SHAKE256 for the recipient-derived spend tag. Its proof circuit binds the 256-bit tag key (the first 256 bits of the recipient master spending witness) and the 384-bit nonce derived from the diversified public key. It supports a 64-member cover.

The new source uses the wallet API to export three receiving addresses, destroys their wallet instances, makes 65 equal-value payments using those public addresses, and then restores each wallet from its own root. All 65 notes have the same 1,317-byte format. The test scans every coin using each incoming view key and separately using each full wallet. It checks the expected recipient, recovered value and exact public ownership key for each accepted receipt.

The test next checks three real, individually authorized offline-v2 carrier transitions from independent state snapshots. The selected note is first spent at position 12 in a 64-coin state, then at position 11 in a shifted 64-coin cover over a 65-coin state. The second transition uses fresh proof randomness, refreshed commitment, source context, exit script and fee. The third transition spends another note sent to the same address. The snapshots are constructed from actual outputs and are independent counterfactual fixtures. They are not three successive accepted ledger transitions. The test checks the canonical decoded carrier through its ordinary apply function, with the balance proof, for each of the three transactions.

For an existing native build with the wallet, carrier and liboqs enabled, run the following from this directory. Use the pinned FiroPQ submodule checkout, its native_bloom build directory, and its static liboqs archive.

```sh
bash run_v2.sh "$LIBSPARKPQ" "$NATIVE_BUILD" "$LIBOQS_ARCHIVE"
"$NATIVE_BUILD/sparkpq_bloom_offline_tests" --prove
```

The new test uses OS randomness for actual wallet roots, KEM encapsulations, opening blinding and proof seeds. Cardinalities, scan assignments and tag-equality outcomes are the expected stable results. Proof sizes and timings of independent runs may vary. The suite is research code. Passing conformance tests establishes ordinary correctness on these fixtures. It gives no quantitative bound on the ability of a payer or outsider to recognize a spending event.

## Separate keyed64 research program

The keyed64 benchmark was run at insomp/libsparkpq revision bc92dd970b1fea990976df864e597e8185201818. From a native build of this checkout, invoke the following command.

```sh
"$KEYED64_NATIVE_BUILD/sparkpq_bloom_keyed64"
```

This experiment has a 64-member, immutable-ID fixture. Its result is separate from the FiroPQ offline-v2 SHAKE256 proof. The upstream test obtains two mints to one reused address while holding just the public address, restores the recipient and spends them. A second independently made proof of the first note has the same tag across changed cover order, fee, withdrawal destination and proof randomness. The integrated membership and transaction statements, wire formats, and security analyses differ between the two suites.
