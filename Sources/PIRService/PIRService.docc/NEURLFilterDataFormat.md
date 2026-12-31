# Data format for NEURLFilter

Understand the data format that Network Extension URL Filter expects.

## Overview

Network Extension on-device examines all URL requests, checking each URL against a Bloom filter built from your URL data set, containing URLs you want to block.
If the Bloom filter match is negative, the URL is not in your data set and it will be allowed immediately. If the Bloom filter match is positive, the match result is not
definitive due to potential false positives. In this case, an off-device URL query will be sent to your PIR server to match against your URL data set to get a final verdict.
If your PIR server responds with a match, the system on-device will block the URL, and the URL request will fail.

## URL Data Record

The URL data record has the URL (excluding the scheme portion) as the key. For example, for URL `https://www.example.com`, the URL key should be
`www.example.com`. If an entry is found matching the URL key, it already indicates a match. So the value for the record is simply set to the integer 1 serving as place holder.

Value | Description
----- | -----------
1     | <Place holder>

## Input file formats

`inputDatabase` in `<fileStem>-config.json` accepts the protobuf formats (`.txtpb`, `.binpb`) and JSON (`.json`):

```json
{
  "rows": [
    { "keyword": "<URL, or base64 of the encrypted URL>", "value": "1" }
  ]
}
```

If the keywords in a JSON file are encrypted, set `decryptionKeyFile` to a key file. Relative paths are resolved like
`inputDatabase`. With `decryptionKeyFile` every keyword must be encrypted, and without it every keyword must be plaintext;
otherwise processing fails. The protobuf formats are always plaintext and can't be combined with `decryptionKeyFile`.

```json
{
  "inputDatabase": "url-list.json",
  "decryptionKeyFile": "key.json"
}
```

```json
{
  "algorithm": "AES-256-CBC",
  "padding": "PKCS7",
  "key_hex": "<64 hex digits>",
  "iv_hex": "<32 hex digits>"
}
```

Keywords are decrypted in memory only; the plaintext is never written to disk. Duplicate keywords in a JSON file are
skipped. If any row is invalid or cannot be decrypted, processing fails and the previous
database is kept. The error lists the invalid rows (up to 20) with their row number and the keyword as written in the file.

For usecases whose name ends in `.url.filtering`, processing also generates the Bloom filter
(`<fileStem>-prefilter.json` and `.dat`) from the same input. The service keeps serving the previous database and Bloom
filter until the next reload.
