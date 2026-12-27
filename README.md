# Cryptid

Cryptid is a CLI tool that attempts to decrypt an encoded string by using brute-force and trying common ciphers and encoding algorithms. 

## Decoding and String Rating

``./cryptid "ENCODED STRING"``

Currently, Cryptid goes through the following methods for string decoding:
- Caesar Cipher
- Atbash Cipher
- Base64 Encoding
- Railfence Cipher
- Hexadecimal Encoding
- Byte AND Encoding with mask
- Byte OR Encoding with mask
- Byte XOR Encoding with mask
- Byte Shift Encoding
- Affine Cipher
- Bacon's Cipher

Once decoded, the strings are scored using word frequency data for the English language to prevent displaying garbage results. The possible results are displayed in order from highest to lowest score.

## References

Word frequency data taken from the first 10,000 entries from Robyn Speer’s
[wordfreq English database](https://github.com/rspeer/wordfreq/blob/master/wordfreq/data/large_en.msgpack.gz).