# Performance

Measured on 2026-12-26 with an AMD Ryzen 7 9800X3D, 32 GB of memory, Windows 11, Rust 1.94.1,
release profile. Captures are synthetic: `fixtures/demo.pcap` repeated. Real ones will give other
numbers, and no comparison with another tool has been made.

## Desktop application

Time between the request to open a file and the moment every packet is indexed, measured from the
interface of the real application. Median of three runs, with the file already in the cache of the
system: the speed of the disk is not included.

| File | Packets | Ready | Memory, peak | One page of rows | One packet explained | Timeline |
|---|---|---|---|---|---|---|
| 256 MiB | 763,700 | 0.52 s | 65 MiB | 1.3 ms | 1.2 ms | 2.6 ms |
| 512 MiB | 1,527,470 | 1.01 s | 101 MiB | 1.3 ms | 1.2 ms | 4.5 ms |
| 1 GiB | 3,054,940 | 1.82 s | 173 MiB | 1.3 ms | 1.2 ms | 7.4 ms |
| 2 GiB | 6,109,950 | 3.74 s | 317 MiB | 1.3 ms | 1.2 ms | 14.1 ms |

Memory is that of the application process, 28 MiB before opening anything. The processes of the web
view, which belong to the system, are not included. Files were opened one after the other in the same
window, from the smallest to the largest.

In a live capture of local test traffic, about 3,000 packets per second, the list never showed an
empty row in 481 consecutive frames.

## Whole command

`octetry read big.pcap`, 1 GiB, 3,054,940 packets, output redirected to a file: **6.5 s, 5.4 MiB peak
working set.** One run.

## Library, from memory

Measured before the protocols above TCP and UDP were added, and not repeated since.

| Benchmark | Data | Time | Packets/s | Bytes/s |
|---|---|---|---|---|
| Read pcap | 10,000 × 64 bytes | 178 µs | 56 M | 4.2 GiB/s |
| Read pcap | 10,000 × 1500 bytes | 430 µs | 23 M | 33 GiB/s |
| Read and dissect, all fields | 10,000 × 566 bytes | 2.98 ms | 3.3 M | 1.8 GiB/s |
| Read and dissect, layers only | 10,000 × 566 bytes | 2.28 ms | 4.4 M | 2.4 GiB/s |

| Dissection of one packet | All fields | Layers only |
|---|---|---|
| Ethernet alone | 58 ns | 51 ns |
| IPv4 alone | 111 ns | 83 ns |
| TCP alone | 132 ns | 94 ns |
| UDP alone | 70 ns | 62 ns |
| Ethernet, IPv4 and TCP | 270 ns | 198 ns |

To reproduce with the same, shortened settings:

```sh
cargo bench -p octetry-capfile --bench read -- --warm-up-time 0.5 --measurement-time 2 --sample-size 50
cargo bench -p octetry-protocols --bench dissect -- --warm-up-time 0.5 --measurement-time 2 --sample-size 50
cargo bench -p octetry-cli --bench pipeline -- --warm-up-time 0.5 --measurement-time 2 --sample-size 50
```

## Notes

- Output dominates the whole command. Its first version removed color codes after buffering, which
  split lines into many small writes: 100 MB took 259 s instead of 2.4 s. The decision is now made
  once, before writing.
- Skipping the tree saves only about a quarter of the time. Route lookup in a `HashMap` is a likely
  cost, not yet profiled.
