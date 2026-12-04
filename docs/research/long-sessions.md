# Long sessions and bursts of results

Measured 2026-12-04 on the change itself against commit `7965b2a`: Apple M4, macOS arm64, Python 3.12, load average 3 to 4.
Other hosts are untested. CPU time and bytes, not wall time, unless a column says so. Texts are generated.

## Keeping the taint file current

Before, `TaintStore.save` rewrote the whole store after every result, inside the call. 1200 results of 500 characters:
17 ms CPU per call in the first quarter and 107 ms in the last (commit `8d1501f`, same `store.py` and gateway path as `7965b2a`); now 2.3 and 2.0 ms,
with the same sources and the same spans.

Two sessions on a virtual clock of 10 calls per second, library only (no gateway, no scans). "Small" is 5000 results (97 % of
500, 2.9 % of 12k, 0.1 % of 100k characters, 1.2 million hashes); "large" is 2000 results of 12k (6.3 million hashes).

| option | session | CPU for saving | per call, first / last quarter | longest save | written | lost by a SIGKILL | CPU at close |
|---|---|---|---|---|---|---|---|
| A. whole save at most every 5 s | small | 8.8 s | 0.53 / 2.9 ms | 0.17 s | 652 MB | up to 5 s | 0.17 s |
| A. | large | 18.5 s | 2.6 / 14.9 ms | 0.92 s | 1381 MB | up to 5 s | 0.95 s |
| A2. the same, at most a tenth of the time | large | 14.4 s | 2.6 / 9.6 ms | 0.90 s | 1102 MB | up to 8.5 s | 0.94 s |
| **B. append each result's new records** (chosen) | small | 0.17 s | 0.03 / 0.03 ms | 1 ms | 13 MB | nothing delivered | 0.2 ms |
| **B.** | large | 0.25 s | 0.13 / 0.12 ms | 1 ms | 67 MB | nothing delivered | below 0.1 ms |

- A still grows with the session, and it cannot keep both bounds: limiting its share of the time (A2) breaks the 5 s.
- B buffered with a timer would save at most the 0.03 to 0.13 ms per call and lose up to the timer's period.
- B with a whole rewrite at the close would bring the close of A back for a file of the same size (12.6 against 12.5 MB; 67.3 against
  67.3 MB). Nothing needs it: loading takes the same time.
- Not chosen either: saving whole in the background. The CPU and the bytes stay.

The price of B is a format version (3) whose last record may be cut off (`docs/TAINT.md`).

**Memory (not changed).** The store in memory takes about 150 bytes per hash: 465 MB for 1000 results of 12k characters of distinct
words (3.2 million hashes; a worst case, ordinary tool output repeats itself). Proposal for a later change: a limit on
the number of hashes, for example 5 million (about 750 MB), after which new results are no longer added and the
audit log and the file say from which call on. Dropping old hashes instead would cost the append-only file.

## The scan cap and the queue

Each scanner has one worker. The cap (2 s indicators, 5 s semantic) started before a request waited for it. Bursts through the gateway
with the real workers and the default policy, taint off:

| results at once | unscanned before | worker restarts before | unscanned now | restarts now | longest wait of a result | most worker time of a result |
|---|---|---|---|---|---|---|
| 4 of 100k | 0 | 0 | 0 | 0 | 0.6 s | 0.22 s |
| 16 of 100k | 3 | 0 | 0 | 0 | 3.2 s | 0.22 s |
| 64 of 500 | 0 | 0 | 0 | 0 | 1.6 s | 0.06 s |
| 64 of 12k | 0 | 0 | 0 | 0 | 1.2 s | 0.02 s |
| 64 of 100k | 63 | 2 | 0 | 0 | 14.2 s | 0.26 s |

One run per cell. An earlier run on a busier host had 36 and 37 of 48 unscanned with 16 at once.

- **Chosen:** the cap is charged from sending a request to its reply. The wait has its own limit per result and scanner, summed over the result's
  requests (edges, whole text, joins): 30 s, twice the longest wait above and room for 6 results that use the
  full semantic cap (15 for the indicators). It is a constant: nobody needs to set it to get a burst scanned, and it grows with the
  cap (4 caps) when a policy raises that. The clock stands still while a worker starts, for at most 180 s in total per result
  (the limit of one start): others may crash one worker after the other.
- A crash costs a few milliseconds of the cap, and the start after it is charged to nobody. So a result gets one
  restart after a crash of its own; after the second crash the rest of it fails with that reason. 25 items that each crash a stub scanner,
  0.5 s added per start: 24 starts and 13.8 s without this rule, 2 starts and 1.1 s with it (`7965b2a`: 3 and 1.2 s).
  No text that crashes the real scanners is known.
- Requests are served first come, first served. A result that uses its whole cap delays the others by that cap
  (and a worker restart), and the others are then scanned.
- Holding the worker for all requests of one result: the same total wait, but small results wait behind a whole large one.
- More than one worker per scanner: about 125 MB more per gateway, and the problem returns with a larger burst.

A limit of the method: a slow text at the end of a result is scanned again in the joins of the next results, under
their own caps. Each of them is then reported unscanned at its start, as before this change.
