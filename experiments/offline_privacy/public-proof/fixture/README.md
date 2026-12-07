# Independent offline wallet proof fixture

The public sample consists of a four-note public ledger fixture, one public statement, and one zero-knowledge research proof transcript. The statement takes 193 bytes. Its fields are the version, chain, accepted root, nullifier, public withdrawal, public fee and external transaction-context digest. The verifier recomputes the expected public fields from the caller's ledger and payment intent. Its CLI does not accept a secret input during verification.

The JSON file supplies four unlabeled public mint records and the public payment intent. Its root must come from an independently accepted ledger snapshot in a real deployment. The included utility reconstructs the root and the external context. There is no on-chain validation in this fixture. For this experiment the destination is a public, synthetic 32-byte identifier. The amount and fee disclose the input amount. All four mints have the same amount. The nullifier is separately tied to the immutable outpoint, independent of the current root.

The generating program uses two independently generated test recipients and two mints to each reusable address. It randomizes recipient order and the selected note with operating-system randomness. It recovers openings using the reference wallet's real ML-KEM-768 and AES-GCM receive path. The circuit takes the private owner authorization key, nullifier key, address KEM public key, opening salt, immutable outpoint, two siblings and two directions. No serialized address, private opening, selected position or selected record accompanies the public statement. The optional JSON includes the entire public set of four records. Its records are not labeled by wallet or ownership. These format and correctness tests do not independently establish cryptographic zero knowledge or recipient anonymity.

## Verify the saved sample

Use Python 3.11 or later and the native verifier built from the accompanying public source. A separate process receives just the canonical proof file and expected statement. The replay driver checks the published metadata first, then copies only the verifier executable, statement and proof to a fresh directory. It also recomputes a changed destination context and checks that the original proof is rejected.

```sh
python3 fixture/public_fixture.py fixture/public/public_fixture.json fixture/public/public.bin
python3 fixture/replay.py ./zkprove fixture/public
```

## Regenerate independently

Supply the path to the reference wallet directory containing reference.py and its compiled provider.so, and choose a new output directory. The provider uses OpenSSL support for ML-KEM-768 and KMAC256. Each run creates independent wallet and MPC-in-the-head randomness, so proof bytes should differ. Disposable keys and plaintext witness files exist only during local proof generation. The driver retains only one representative proof with public inputs.

```sh
python3 fixture/reproduce_family.py ./zkprove /path/to/reference-wallet /new/output
```

The companion tests prove the same coin's spend under an alternate four-record fixture with a different decoy, fee and destination, and a different coin to the same receiving address under the original root. All three are isolated hypothetical spends. The driver checks equality of the first two nullifiers and inequality of the third. A ledger consumer must enforce uniqueness itself.
