# ssh-vanity-mldsa44-ed25519

Generates OpenSSH `ssh-mldsa44-ed25519` keys whose SHA256 fingerprint
matches a pattern. The keys need OpenSSH 10.6 or later.

## Install

Download a binary from the
[releases](https://github.com/nothub/ssh-vanity-mldsa44-ed25519/releases),
or build with Go 1.27+:

```sh
go install github.com/nothub/ssh-vanity-mldsa44-ed25519@latest
```

## Usage

```sh
$ ssh-vanity-mldsa44-ed25519 -i -m prefix -f ~/.ssh/id_mldsa44_ed25519 hub
searching with 12 workers, ~3.28e+04 attempts expected
512 SHA256:HUbI1kSh8+csryfJHqxP1e/ROMCqFK6gihlpNDRRrCY hub@host (MLDSA44-ED25519)
```

Patterns match as `prefix`, `suffix` or `substring` (the default), and `-i`
ignores case. The key is written without a passphrase. Add one with
`ssh-keygen -p -f PATH`. All flags are in [USAGE.txt](USAGE.txt).

## How it works

The composite key is an ML-DSA-44 key followed by an Ed25519 key. The
tool generates the ML-DSA-44 half once and then tries Ed25519 seeds only,
so an attempt costs one Ed25519 keygen plus one SHA256 over the last
blob bytes. That is about 66k attempts/s per core. Each pattern char
multiplies the expected work by 64 (32 for a letter with `-i`).
