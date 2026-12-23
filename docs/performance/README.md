# Performance

Measured on 2026-12-26 with an AMD Ryzen 7 9800X3D, 32 GB of memory, Windows 11, Rust 1.94.1,
release profile. Synthetic packets, one thread. Real captures will give other numbers, and no
comparison with another tool has been made.

## Whole command

`octetry read big.pcap`, output redirected to a file: 1 GiB, 11,538,000 packets made by repeating
`fixtures/sample.pcap`. **18.5 s, 5.3 MiB peak working set.** The output file is 1.1 GB. One run.

## Library, from memory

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
