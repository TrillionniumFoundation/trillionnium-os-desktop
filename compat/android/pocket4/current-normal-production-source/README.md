# Pocket4 f36c131c normal source checkpoint

This packet preserves complete Droidloom source commit
f36c131c3de258c78fd38bb5356d7df5fbfd5529, parent
95b676dd79a0344c551e469ed6742151739519f4, package release 26.
It contains 4,444 source files / 93,196,148 bytes. Its exact Git tree is
373fea1dc459f003d2d6c808a44079a5efba86dd.

This is a source checkpoint. It does not establish production readiness,
Android boot, application acceptance, or service readiness. The original
WebView recipe and actual producer artifact remain pending for this checkpoint.
Later commits, including the release 27 signer-parser repair, are outside this
capsule and require their separately identified source successor.

## Transport format

The original SOURCE-CAPSULE.tar.xz is preserved byte-for-byte as two ordered
transport parts. The first part is exactly 7 MiB (7,340,032 bytes); the second
is 6,752,032 bytes. This only accommodates the GitHub connector's 16 MiB request
limit after base64 expansion. Neither the compressed archive bytes nor the
underlying tar payload, source files, modes or Git tree were changed.

The six published files are the two parts, SOURCE-ROWS.json, MANIFEST.json,
README.md and FILES.sha256. SOURCE-ROWS.json records every source path, Git
mode, byte count, SHA-256 and Git blob ID. MANIFEST.json binds both parts and
the exact reconstructed original archive.

## Verify and reconstruct

Use a fresh directory containing the six published files. First authenticate
FILES.sha256 against the digest pinned by the reviewed publication. Then:

    set -eu
    sha256sum --check --strict FILES.sha256
    set -C
    cat SOURCE-CAPSULE.tar.xz.part-000 SOURCE-CAPSULE.tar.xz.part-001 > SOURCE-CAPSULE.tar.xz
    test "$(wc -c < SOURCE-CAPSULE.tar.xz)" -eq 14092064
    printf '%s  %s\n' '19b20fcf022443ea75b58a9377bdd32a6b105aa987924216dbfd24ef88919588' 'SOURCE-CAPSULE.tar.xz' | sha256sum --check --strict
    xz --test SOURCE-CAPSULE.tar.xz
    mkdir reconstructed-source
    tar -xJf SOURCE-CAPSULE.tar.xz -C reconstructed-source

The reconstructed archive's Git blob SHA-1 is
2e0b6dbcf95ff5db6556e5867847ff9bfe1ba20b. This is its file identity;
the complete archive is published as the two parts, not as a separate blob.

## Reproduction and evidence

From a repository containing the exact source commit, reproduce the original
archive at a new destination:

    git -C /absolute/path/to/source -c tar.umask=0022 archive --format=tar f36c131c3de258c78fd38bb5356d7df5fbfd5529 | xz --threads=1 --check=crc64 -6 -c > /new/destination/SOURCE-CAPSULE.tar.xz

A GNU split reproduction in a fresh output directory is:

    split -b 7340032 -d -a 3 SOURCE-CAPSULE.tar.xz SOURCE-CAPSULE.tar.xz.part-

The original checkpoint publication independently extracted all 4,444 members,
compared their bytes, modes and blob identities, recomputed the complete Git
tree, and compared a second git-archive payload with the decompressed capsule.
Its temporary extraction was removed. The transport split was then reassembled
and its full byte count, SHA-256 and Git blob identity were independently checked.
No build or runtime acceptance is issued by this packaging verification.
