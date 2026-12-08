# Size run with 16,777,216 distinct note headers

Public outputs from the depth-seven run using libsparkpq commit 6fa670a2aa811b44ee656aa1a50be0fc2a8fda6b. The local model admitted AB and BC. It rejected AC after its fresh proof for the new root verified and the tag matched AB.

| Case | Membership response bytes | First device bytes | Second device bytes | Complete joint proof bytes | Complete spend frame bytes | Attempts | Prove seconds | Verify seconds |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| AB, note 1 | 59,489 | 24,273 | 24,267 | 108,077 | 108,789 | 2 | 35.975 | 3.777 |
| AC, note 1 retry | 59,512 | 24,268 | 24,276 | 108,104 | 108,816 | 7 | 62.434 | 3.826 |
| BC, note 2 | 59,502 | 24,263 | 24,272 | 108,085 | 108,797 | 4 | 44.396 | 3.519 |

The joint proof includes 48 bytes for the identifier, common challenge and three response lengths. The spend frame adds 712 bytes of public fields and framing. Device response columns refer to the two selected participants in each row.

[Raw spends and tags](spends.csv) · [Payment records](payments.csv) · [Timing, cache behavior, hardware and reproduction](../distinct-cover.md)
