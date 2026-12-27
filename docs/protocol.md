# Aurora Style 600 EMB / MyPatterns UDP protocol reference

Reverse-engineered from operator-supervised experiments on one machine. This is an independent, incomplete specification, not manufacturer documentation.

## Transport and framing
Client UDP 8889 → machine UDP 8888. Little-endian uint16 at offset 0 = datagram size minus 2; byte 2 XOR checksum such that XOR of all bytes is zero; byte 3 opcode; payload begins at byte 4. Verify exact length, checksum, peer, expected opcode and state. Handshake request is 61 bytes; response is 179 bytes. Client identity uses a braced UUID; IP field 16 bytes, UUID field 40 bytes. Response includes machine IP and MAC, both checked before selection.

| Request | Reply | Meaning |
|---|---|---|
| 00 | 01 | Discover / select, flag in byte 4 |
| 2A | 2B | Keepalive |
| 1E | 1F | Status, request payload 04 |
| 18 | 19 | Hoop code (uint32 LE), 0 absent, 1 120×180, 2 50×70 |
| 2C | 2D | Calibration, reply 0 success (requires physical safeguards) |
| 26 | 27 | Settings request, two bytes; reply acknowledgement |
| 24 | 25 | File prepare / finalize; payload 01 |
| 14 | 15 | Transfer preparation; can move carriage |
| 0E | 0F | File header, byte count, name padded to 64 bytes, uint32 byte sum |
| 10 | 11 | 256-byte chunks; acknowledgement index |
| 12 | 13 | Stored design metadata, size and sum (77-byte reply) |
| — | 05 | Final result, uint32 0 accepted |
| — | 08 | Progress (73 bytes, LE uint32 stitch counter at 68) |
| — | 0B | Manual position (72 bytes, LE uint32 index at 68) |
| — | 1C | Event (8 bytes, LE uint32 reason at 4; 0 upper thread, 2 raised foot; other codes not fully resolved) |

Chunks contain end offset, total block count and zero-based index as three uint32 LE fields, 256 padded bytes and a one-byte attempt field. Verify every ACK, both final result and acknowledgement, and readback size plus checksum. Do not retry motion after an uncertain response.

## HSING12 (ZHS)
The format starts with ASCII HSING12. The header stores dimensions in tenths of a millimeter (height before width for physical hoop selection). Records are three bytes; MOVE 01, STITCH 02, color change 04, end 80, groups of up to 84 records followed by checksum 10. Coordinate bits are interleaved between two record bytes. See monitor.py and optional converter source for precise validation, including extended delta interpretation, per-color stitch count and complete motion bounds. Header checksum convention is not fully resolved; record checksums and wire byte sum are validated independently.

## Settings
Two-byte observed bit fields: byte A bit 1 jump trimming, bits 2–4 length in mm, bit 6 color-change trim, bit 7 end trim; byte B bit 0 first tie, bit 1 last tie, bit 2 upper thread sensor, bit 3 lower thread sensor. Unknown bits are preserved. ACK is not a separate settings readback. No arbitrary-command API.

## Evidence and limits
Physically observed transfer examples: 50×70 with 53 acknowledged blocks; 120×180 with 186 acknowledged blocks. Final size and byte sum matched independent storage metadata. Calibration completed with hoop absent and operator confirmation. Raw device captures and private embroidery data are intentionally excluded; tests generate synthetic files. Native start/pause/speed are not implemented. No guarantees for other firmware.

