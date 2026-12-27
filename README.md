# Aurora Embroidery Connector — Aurora Style 600 EMB Wi-Fi protocol

An experimental open-source, local-first connector for transferring embroidery designs to the **Aurora Style 600 EMB** embroidery machine over Wi-Fi. It implements the observed MyPatterns UDP protocol and provides a local HTTP API and command-line interface for ZigZag and other applications. No smartphone, cloud account or separate Linux server is required by the standalone runtime.

**Status:** experimental source preview, not an official Aurora or ZigZag product. The protocol core has been physically tested on one Aurora Style 600 EMB; the new portable launcher is tested offline, not yet physically validated on every operating system. Native ZigZag GUI integration is not included.

[Русская инструкция](docs/README.ru.md) · [Protocol reference](docs/protocol.md) · [API and safety](docs/api.md) · [PES conversion](converter/README.md)

## What is supported?

| Capability | Evidence |
|---|---|
| UDP discovery and selection of known machine IP/MAC | Physical |
| Calibration with hoop removed, foot raised and needle at top dead center | Physical via gateway |
| ZHS upload, acknowledgement per 256-byte block, final size/checksum readback | Physical, 50 × 70 and 120 × 180 mm |
| PES preparation using ZigZag's format reader | Existing converter, physical transfer; source build instructions |
| Settings, stitch progress, errors, wire journal | Observed on real machine; local reporting is experimental |
| Local API without Debian | Offline tests, requires hardware validation |
| Remote start, speed and pause controls | Not implemented |

## Get started on Windows, Linux or macOS

Install Python 3.11+ and Git. Clone this repository and open a terminal inside it. Find the machine's actual IPv4 and MAC address in your router's DHCP leases. Close MyPatterns and other controllers first. The machine must be on your isolated/trusted LAN. Example addresses below are placeholders; substitute your own.

```sh
python standalone.py --machine-ip 192.168.1.123 --machine-mac 02:00:00:00:00:01
```

In a second terminal:

```sh
python cli.py status
python -m unittest discover -v
```

Default mode is read-only with respect to physical motion. See [API and safety](docs/api.md) before enabling motion. Export PES in ZigZag, convert to ZHS with the optional [converter](converter/README.md), then stage and upload it. Start sewing on the machine manually.

## Frequently asked questions

**Can I send embroidery from my computer without MyPatterns?** The protocol core supports verified transfer over local UDP. Standalone mode exposes it over an authenticated loopback API; physical validation of this new launcher remains pending.

**Does this replace ZigZag?** No. ZigZag is the embroidery editor; this is an external connector. Export a design and use the connector CLI/API. No patch to your installed ZigZag is required.

**Can I use it with other embroidery machines?** No compatibility is claimed beyond Aurora Style 600 EMB. Similar protocol names do not imply identical firmware behavior.

**Does the connector start stitching automatically?** No. It never issues an automatic sewing-start command.

## Contributing

Use synthetic, anonymized protocol fixtures only. Do not commit Wi-Fi credentials, machine identities, embroidery files, full packet captures or local journals. See [SECURITY.md](SECURITY.md).

Licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE) for upstream attribution.


## Integrate with Codex and MCP clients

See [optional MCP integration](docs/mcp.md). The local HTTP API is available to any client; ZigZag is used to prepare and export the design.
