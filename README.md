# ssh-vanity-mldsa44-ed25519

Generates vanity mldsa44-ed25519 ssh keys.

## Install

Download a binary from the
[releases](https://github.com/nothub/ssh-vanity-mldsa44-ed25519/releases),
or build with Go 1.27+:

```sh
go install github.com/nothub/ssh-vanity-mldsa44-ed25519@latest
```

## Usage

```sh
$ ssh-vanity-mldsa44-ed25519 -i -m prefix -f ~/.ssh/id_mldsa44_ed25519 foo
searching with 12 workers, ~3.28e+04 attempts expected
512 SHA256:fOopm2k04QN1GkJDyM5u9uqA2iW8c3rWxvigfk7c+U4 foo@host (MLDSA44-ED25519)
```

The key is written without a passphrase. Add one with
`ssh-keygen -p -f PATH`. For all flags, check [USAGE.txt](USAGE.txt).

## How it works

The tool creates the ML-DSA-44 half of the key once and only retries the
Ed25519 half, at about 66k attempts/s per core. Each pattern char makes
the search 64 times longer (32 for a letter with `-i`).
