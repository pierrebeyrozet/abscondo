# abscondo

A small learning project for packing a directory of source files into a
carrier file (a PDF by default), encrypted, and extracting it back later.

It is an exercise in applied cryptography and file-format plumbing — not a
tool for moving data you aren't authorized to move. See **Responsible use**.

## Pipeline

```
pack:    files -> tar (in memory) -> zlib -> AES-256-GCM -> append to carrier copy
unpack:  read trailer -> AES-GCM decrypt (verify) -> zlib -> extract tar -> files
```

- **tar** gives a standard, binary-safe archive (path stored once per file,
  deterministic headers).
- **zlib** is applied by the container only when it actually shrinks the data.
- **AES-GCM** provides confidentiality *and* integrity; the header is
  authenticated as associated data.
- The encrypted container is appended to a copy of the carrier under
  `loaded/`; extraction writes to `assets/<project>/`.

## Requirements

- Python 3.9+
- `pip install -r requirements.txt` (`pycryptodome`, `python-dotenv`)

## Setup

Create a `.env` in the project root (it is git-ignored):

```
ABSCONDO_PASSPHRASE=your-passphrase
```

A real `ABSCONDO_PASSPHRASE` environment variable takes precedence over
`.env`. If neither is set, you'll be prompted.

## Usage

```bash
# pack DIRECTORY_TO_LOAD into a copy of CARRIER_FILE_PATH (-> assets/loaded/...)
python app.py pack

# read it back and reconstruct into assets/<PROJECT_NAME>/
python app.py unpack
```

`app.py` is a thin entry point; the same CLI is available as
`python -m abscondo pack|unpack`.

Both commands read `config.ini` by default. Options:

```bash
python app.py pack   --carrier other.pdf --source ./mydir --extensions .py,.ipynb,.md
python app.py unpack --carrier other.pdf --project myproj --out /tmp/out
```

`unpack` uses the `loaded/<name>` copy next to the carrier if it exists, so
you don't need to track the loaded path separately.

### `config.ini`

| Key | Meaning |
|---|---|
| `CARRIER_FILE_PATH` | The carrier file to copy (e.g. a PDF). |
| `DIRECTORY_TO_LOAD` | Directory whose files are packed. |
| `PROJECT_NAME` | Output folder name under `assets/`. |
| `EXTENSIONS` | Comma-separated extensions to include (`.py,.ipynb`). |

## Project layout

```
app.py                # thin entry point: `python app.py pack|unpack`
abscondo/             # the package
    cli.py            # argparse CLI (also `python -m abscondo`)
    encrypter.py      # AES-GCM container + scrypt key derivation
    filehandler.py    # carrier copy, trailer framing, tar build/extract
    compression.py    # zlib helpers
tests/                # unittest suite
config.ini
requirements.txt
```

## Container format (version 2)

The encrypted blob appended to the carrier:

```
off  size  field
0    4     magic      b'ABSC'
4    1     version    0x02
5    1     comp       compression method (0 = none, 1 = zlib)
6    16    salt       (scrypt)
22   12    nonce      (GCM)
34   4     ct_len     big-endian uint32
38   N     ciphertext
38+N 16    GCM tag
```

The header (`magic`..`ct_len`) is fed to GCM as associated data, so tampering
with any header byte — including the compression method — is detected.

### Trailer frame

The container is followed by a plaintext trailer:

```
<payload><__ABS_TRAILER__><20-digit zero-padded length>
```

`unpack` finds the trailer by searching from the end of the file, so trailing
bytes (for example a newline a mail system appends) don't break extraction.

## Behavior notes

- **`.ipynb` files are stripped** of cell outputs and execution counts before
  packing — usually the bulk of a notebook and not needed to reproduce code.
  Recovered notebooks are therefore not byte-identical to the originals.
  Non-notebook files round-trip byte-exactly.
- **Binary files are supported** (the payload is a tar archive, not text).
- **Deterministic payloads**: tar entries use a fixed mtime/mode, so the same
  inputs produce the same payload.
- **Re-running `pack` is safe**: it re-copies the pristine carrier over the
  `loaded/` copy, so the payload isn't doubled.
- **Format changes break old payloads**: this is container version 2; payloads
  built with earlier versions will be rejected.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Security notes

- **Key derivation**: scrypt (`N=2**14, r=8, p=1`) from your passphrase, with a
  fresh random salt per payload. No key material is stored in the repo.
- **Old key in history**: an earlier version hard-coded an AES key in source
  and committed it. It is inert for new payloads, but it remains in git
  history — if you ever publish this repo, rotate/replace the history
  (`git filter-repo`) or make a fresh start.
- **This is not concealment**: the payload is appended, not hidden. The carrier
  grows by the size of the encrypted container, and the trailer is plaintext.
  That's inherent to the design and by choice.

## Responsible use

This app is for moving data you own or are authorized to move. Code written in
the course of employment is usually your employer's IP, and bypassing corporate
monitoring/controls is typically a policy and contract violation independent of
the IP question. If you want to move your own work, ask for permission — most
organizations have an approval path for that.
