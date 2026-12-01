# FIDO metadata tooling

Build and query the pinned FIDO metadata verifier in a container:

```sh
docker build -f tooling/Dockerfile -t dgp-mds:dev .
docker run --rm --read-only --tmpfs /tmp dgp-mds:dev query --bundled 'desc cnt yubikey' > trusted-authenticators.json
dgpctl system attestation create yubikey-hardware trusted-authenticators.json
```

Select `yubikey-hardware` in a group's `webauthn_attestation_ca_list`. Profile
names are the units intersected across groups; use separate profiles when models
must be selected independently. Inspect `system attestation get NAME` before
changing a profile and pass its original `--revision` to update/delete.

The bundled `mds.blob.jwt` is the signed feed downloaded from
<https://mds.fidoalliance.org/>. The image verifies its signature and parses its
approved devices at build time using `fido-mds-tool` 0.6.2 with the documented descriptive-field compatibility fix
in `vendor/README.dgp.md`. It is a release
snapshot, not a live revocation service. Review freshness and manufacturer
status before approving trust. The server independently checks attestation
chain validity and currently configured model permissions on each use.

For a live fetch, use a writable directory owned by container UID 10001:

```sh
docker run --rm --read-only --tmpfs /tmp -v ./metadata:/data dgp-mds:dev fetch --path /data/mds.blob.jwt
docker run --rm --read-only --tmpfs /tmp -v ./metadata:/data:ro dgp-mds:dev query --path /data/mds.blob.jwt 'desc cnt yubikey' > trusted-authenticators.json
```

Fetch validates before atomically replacing the cache. If the live feed cannot
be fetched/parsed, use `query --bundled` explicitly; the tool never silently
substitutes old metadata or changes server trust. Failed queries return a
nonzero status and no trust output. Raw upstream commands remain available via
`--entrypoint fido-mds-tool`, including `query --help`.

Validate the packaged tool without network access (all checks stay in containers):

```sh
docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges -v "$PWD/tooling/test_mds.py:/test_mds.py:ro" \
  --entrypoint python dgp-mds:dev /test_mds.py
```

This release snapshot is feed **304**, with `nextUpdate` **2027-01-01**, verified
by the image build. Its exact bytes are recorded in `mds.sha256`. Live fetches
reject an overdue feed; explicit bundled queries display the snapshot metadata
so its age can be reviewed. Query output alone never updates running policy.
