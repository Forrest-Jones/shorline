# Security and acceptable use

- Shorline's network checks (`--tls`, `--ssh`) perform standard client handshakes against the targets you name, and nothing else. Only scan systems you own or are explicitly authorized to assess.
- Shorline never writes private key material to its outputs. Embedded keys are reported with a redacted snippet.
- Report vulnerabilities in Shorline privately through GitHub Security Advisories on this repository.
