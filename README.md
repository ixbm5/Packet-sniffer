# Packet Sniffer

A small C/libpcap project for capturing live TCP traffic and saving packets into separate `.pcap` files by flow.

## What it does

- captures live TCP traffic from a network interface
- applies a TCP BPF filter before processing packets
- reads IPv4 and TCP header fields
- saves each flow into its own `.pcap` file
- prints a short packet summary while running

## Build

```bash
make
```

## Run

List interfaces:

```bash
./packet_sniffer --list
```

Capture on the default interface:

```bash
sudo ./packet_sniffer
```

Capture on a specific interface:

```bash
sudo ./packet_sniffer eth0
```

## Files

- `packet_sniffer.c` main source file
- `Makefile` build command
- `sample-logs/` sample output logs

## Numerical notes

- max tracked flows: `256`
- file name buffer: `128`
- flow lookup uses a simple linear scan

## Notes

- requires `libpcap`
- requires root privileges for live capture
- generated `.pcap` files are ignored by `.gitignore`
