# Security and acceptable use

- pqcmap's network checks (`--tls`, `--ssh`) perform standard client handshakes against the targets you name, and nothing else. Only scan systems you own or are explicitly authorized to assess.
- pqcmap never writes private key material to its outputs. Embedded keys are reported with a redacted snippet.
- Report vulnerabilities in pqcmap privately through GitHub Security Advisories on this repository.
