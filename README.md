# Python for Security — Network Programming Exercises

A collection of early Python security and networking exercises. The repository currently includes an Nmap scanner experiment and basic TCP client/server socket examples.

These are learning projects, not production-ready security tools. The documentation below describes the current source and identifies improvements required before the examples can be presented as working demonstrations.

## Repository contents

### Nmap Scanner

Path: [Nmap Scanner/scanner.py](./Nmap%20Scanner/scanner.py)

An interactive Python-Nmap experiment that asks for a target and scan category, then attempts to run selected Nmap options.

**Source-review findings:**
- Several print statements contain syntax errors.
- Some scan arguments use malformed or non-standard option strings.
- Input validation and error handling are incomplete.
- There is no explicit authorization/scope confirmation.
- The script assumes scan results contain expected host/protocol keys.

### TCP socket exercises

- [TCP client](./TCP/tcpclient.py)
- [TCP server](./TCP/tcpserver.py)

These files explore TCP socket creation, connection, listening, and message exchange. The current examples contain incomplete or incorrect socket calls and require correction before they can be presented as working demonstrations.

## Learning objectives

- Practise Python syntax and command-line interaction.
- Explore how Python can invoke network-security tooling.
- Understand TCP client/server socket concepts.
- Learn to validate input, handle exceptions, and inspect process exit codes.
- Improve code quality through small, testable changes.

## Requirements

The Nmap experiment imports python-nmap and requires the Nmap executable to be installed separately. The TCP examples use Python's standard socket library.

```bash
python3 -m pip install python-nmap
```

## Safe-use boundaries

Only scan systems and networks you own or have explicit permission to assess. Start with a local lab target. Do not run broad or intrusive scans against third-party systems.

## Planned improvements

1. Fix syntax and socket API errors.
2. Add target and port validation.
3. Require explicit authorized scope before scanning.
4. Handle missing Nmap, timeouts, and non-zero exit codes.
5. Add unit tests and safe sample output.
6. Separate reusable functions from interactive input.
