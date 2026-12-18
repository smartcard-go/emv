# emv

Pure-Go (`CGO_ENABLED=0`), strictly **read-only** EMV payment card inspector (Visa, Mastercard, American Express, etc.) for contact and contactless PC/SC readers.

- **Never** sends `VERIFY` (PIN) or `GENERATE AC` (transaction cryptogram).
- Masks the PAN by default (pass `--show-pan` to reveal).
- Skips `GET PROCESSING OPTIONS` by default so your card's internal ATC is untouched (pass `--gpo` if a card requires GPO to expose its AFL records).

## Usage

```sh
emv readers
emv inspect
emv inspect --gpo --show-pan
emv inspect --contactless --json
```

## License

MIT — see [LICENSE](LICENSE).
