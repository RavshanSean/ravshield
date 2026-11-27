# Offline hash intelligence
Use a trusted JSON array of records with algorithm (sha256, sha1, md5), digest, classification (malicious or trusted), label and source. Trusted records require SHA-256 and never suppress findings. Identical duplicates are deduplicated; conflicting records are rejected. No threat feed is bundled. Hash matches are indicators, not definitive verdicts. MD5 and SHA-1 matches receive medium priority; SHA-256 malicious matches receive high priority. Database limit: 16 MiB / 100,000 records. Target limit: 256 MiB. Final-component symlinks are rejected. Keep databases outside scanned directories.

`ravshield scan FILE --hash-db DB.json --json`

`ravshield batch DIRECTORY --hash-db DB.json --json`
