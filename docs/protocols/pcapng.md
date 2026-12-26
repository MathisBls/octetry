# Pcapng files

Specification: [draft-ietf-opsawg-pcapng-05](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcapng/05/),
an Internet-Draft.

**Implemented.** Versions 1.0 and 1.2, several sections with either byte order, interface
descriptions (link type, snapshot length, `if_tsresol`, `if_tsoffset`), enhanced, simple and obsolete
packet blocks.

**Not implemented.** All other blocks are skipped: name resolution, statistics, decryption secrets,
custom. So are the other options: comments, interface names, packet flags, hashes. Packets do not
tell which interface they come from, only its link type.

**Reading**

- The total length of a block must be a multiple of 4, large enough for its type, and the same at
  both ends.
- Packets above a configurable limit (256 KiB by default) are refused before any allocation. Skipped
  blocks and options are never stored, whatever their size.
- A section describes at most 65,536 interfaces, which bounds memory.
- The section length is ignored: a section ends where another one starts.
- Another version is an error. The draft suggests skipping such a section, but its packets would then
  disappear silently.
- An option that overruns its interface description, or `if_tsresol` or `if_tsoffset` with a wrong
  length, is an error: timestamps would be wrong without notice. A missing end of options is
  accepted. Options of other blocks are not examined.
- Timestamps are truncated to the nanosecond.
- Simple packet blocks have no timestamp. It is reported as zero.
- As for pcap, any damage is fatal, the snapshot length is not enforced, and a captured length above
  the original length is accepted. If the file ends inside a packet block, the packet bytes present
  are delivered before the error.
- The blocks before the first packet are read when the file is opened, to know the precision of
  timestamps. On a live pipe, opening therefore waits for the first packet.

**Writing.** One little-endian section, nanoseconds, enhanced packet blocks, and one interface per link
type, described when first used. A packet dated before 1970 or after July 2554 gets the
nearest time the format can hold, and the writer counts such packets, so that one odd date does not
prevent saving the others.

**Random access.** An index entry takes 32 bytes. It includes a 16-bit digest of the 12 bytes before the
packet data, checked when the packet is read again, to detect most cases of a file replaced in the
meantime. A change limited to packet data is not detected.
