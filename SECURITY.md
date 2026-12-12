# Security Policy

## Safe Usage
ByteAutopsy is a **strictly static** analysis tool. It reads bytes from target PE binaries and never executes, loads, or emulates analyzed files. Always handle unknown malware samples inside an isolated virtual machine without network access.

## Reporting a Vulnerability
If you discover a bug that causes unsafe file writes, path traversal, or parser crashes on malformed PE headers, please open a GitHub Security Advisory or submit an issue with a minimal, inert byte reproduction case (never upload live malware samples to the repository).
