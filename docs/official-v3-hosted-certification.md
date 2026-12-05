# Hosted official-v3 certification

This procedure is destructive and accepts only a new disposable synthetic
mailbox space on the exact Spaces-capable PDS supplied with `--origin`. There
is no compiled provider-origin allowlist: the observed origin is recorded in
the resulting evidence and later admission must match it exactly. The member
account itself does not have to be disposable; the exact
`comail-cert-v3-<run-id>` space must be fresh and contain no records or blobs.
The procedure never activates a mailbox authority or writes real mail.

For the hosted callback relay, pass a target-bound `--client-id` to each command.
Append `?authority=<URL-encoded-DID>&skey=<URL-encoded-space-key>` to the
provisioning or steady metadata URL, in that order. Use standard query encoding
and the same DID and key as the requested grant. For example, a synthetic
target's provisioning URL ends with
`/certification/oauth/provision/client-metadata.json?authority=did%3Aplc%3Aaaaaaaaaaaaaaaaaaaaaaaaa&skey=comail-cert-v3-example`.
Keep the callback URL unchanged. The steady URL uses the same query with
`/certification/oauth/steady/client-metadata.json`; use that exact client ID
again for certification and any revocation retry. These metadata responses
declare the exact requested scopes because PDS authorization servers compare
scope strings literally. The query cannot select other permissions or callbacks.

1. Create an owner-only working directory and encrypted OAuth vault with
   `comail-pds-lab vault-init`.
2. Provision the exact key `comail-cert-v3-<run-id>` with
   `comail-pds-lab oauth-provision --origin <exact-pds-origin>`. That one-time
   grant is revoked and deleted by the provisioning command.
3. Acquire the exact steady append-only grant with `comail-pds-lab oauth-login
   --origin <exact-pds-origin> --session-id-file <new-owner-only-path>`. The
   grant is limited to this DID, key, five mailbox collections,
   message/rfc822 blobs, and read/create. It has no space management, update,
   or delete action.
4. Run `comail-pds-lab certify-official-v3-hosted --commit --disposable` with
   the same DID, optional handle, exact PDS `--origin`, callback, vault/key,
   session-handle file, run ID, and a new absolute work directory.

The runner verifies initial record emptiness and final exact collection/rkey
completeness using single, stable, source-authenticated repository acquisitions. Because
the CAR source API does not enumerate unreferenced orphan blobs, the runner checks
initial blob emptiness separately through the authenticated `listBlobs` API. It runs
only deterministic synthetic challenges, closes and reconstructs the complete local
runtime before recovery, and remotely revokes the OAuth tokens and deletes the encrypted
session and session-handle file before writing evidence. Any failed cleanup suppresses
evidence and must be resolved before retrying.

The wrong-space credential challenge uses a certification-only read probe.
It sends the existing credential to `com.atproto.space.getBlob` on the pinned
host and account, with the space key derived by appending `-wrong-space` to
the disposable certification key. The probe accepts only a canonical raw
blob CID and cannot select another origin, account, endpoint or request body.
Ordinary credential reads still reject a different space before HTTP. A local
rejection does not count as provider evidence; certification requires an
actual HTTP denial from the provider.

If a run fails after writing synthetic records, retry with a new run ID and
fresh disposable space. Revoke the failed run's grant before retrying. Do not
reuse its nonempty space or broaden a grant to clear it.

The resulting evidence certifies the pinned observable hosted behavior/schema
epoch. It does not claim a hosted source commit and does not enable the
default-off authority adapter by itself.
