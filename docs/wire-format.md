# Registry v1 wire format

All JSON is UTF-8. `index/root.json` is a JSON object with exactly `payload` and `signature`. Both values use unpadded base64url. `payload` decodes to the exact UTF-8 JSON bytes signed by Ed25519. Decode `signature` to 64 bytes and verify the original payload bytes with the configured raw 32-byte public key before interpreting the payload. The public key is provisioned out of band.

```jsonc
// Decoded payload, illustrative build with one project
{
  "schemaVersion": 1,
  "revision": 1,
  "generatedAt": "2026-12-01T00:00:00Z",
  "catalog": {"path": "snapshots/1/catalog.json.zst", "sha256": "<64 lowercase hex>", "size": 100},
  "catalogJson": {"path": "snapshots/1/catalog.json", "sha256": "<64 lowercase hex>", "size": 240},
  "revocations": {"path": "snapshots/1/revocations.json", "sha256": "<64 lowercase hex>", "size": 37},
  "mods": {
    "<projectId>": {"path": "snapshots/1/mods/<projectId>.json.zst", "sha256": "<64 lowercase hex>", "size": 185}
  }
}
```

```json
{"schemaVersion":1,"revision":1,"categories":[],"mods":[]}
```

`catalog.json` and the decompressed `catalog.json.zst` have identical bytes. The detail file decompresses to the corresponding full project object from `mods`. Each descriptor verifies the exact bytes fetched, including compressed bytes where applicable. Resolve paths relative to the directory containing `root.json`, and require the exact paths for the validated revision and project IDs. Revision is a positive JavaScript-safe integer. Clients persist the highest successfully activated revision and the digest of its signed payload. Reject lower revisions and different payloads at an already installed revision. Verify the catalog and revocations together before activating a revision. Keep the last valid snapshot when either check fails.

The following is a shape example for integrators. Placeholders are documentation only.

```jsonc
{
  "id": "touch-controls",
  "internalId": "touch_controller",
  "name": "<project display name>",
  "summary": "<one-line summary>",
  "description": "<Markdown>",
  "type": "mod",
  "authors": [{"name": "<author>"}],
  "maintainers": [{"githubId": "12345", "name": "<maintainer>", "username": "example"}],
  "categories": ["utility"],
  "tags": [],
  "license": "MIT",
  "screenshots": [],
  "status": "published",
  "createdAt": "2026-12-01T00:00:00Z",
  "updatedAt": "2026-12-01T00:00:00Z",
  "versions": [{
    "version": "1.0.0",
    "gameVersions": ["26.3"],
    "apiVersion": "0.2",
    "wasm": {"sha512": "<128 lowercase hex>", "toolchain": "<Horizon toolchain string>", "side": "client"},
    "platforms": ["ios", "ipados"],
    "capabilities": ["registries"],
    "dependencies": [],
    "conflicts": [],
    "channel": "stable",
    "changelog": "<Markdown>",
    "file": {
      "id": "<stable URL-safe file ID>", "name": "<asset>.hmod", "size": 1024,
      "sha256": "<64 lowercase hex>", "url": "<fixed GitHub release asset URL>", "mirrors": []
    },
    "publishedAt": "2026-12-01T00:00:00Z"
  }]
}
```

The project may also include `sourceUrl`, `issuesUrl` and `icon: {url, sha256}`. Each screenshot contains `url`, `sha256` and `alt`. `wasm` can also carry `builtWith`, `memoryMiB` and `linked`, a map of Horizon internal IDs (or the reserved Horizon `std` library) to exact WASM SHA-512 digests. `wasm.side` is `client`, `server` or `both`. `dependencies` and `conflicts` refer to `projectId`. Their optional `version` uses Horizon's Rust SemVer requirement syntax and defaults to `*`. `dependencies.kind` is `required` (default) or `optional`. Dependencies and conflicts may specify `side` (default `both`), and conflicts may specify `kind: "incompatible"` (default) or `"discouraged"`. A mirror has `url` and the same `sha256` as the original file.

The built-in media source is `https://raw.githubusercontent.com/NativeCraftLauncherRust/NCLR-ModAssets/<40 lowercase hex commit>/media/<64 lowercase hex SHA-256>.<ext>`. The digest in the path equals the image descriptor's `sha256`. Supported extensions are `png`, `jpg`, `jpeg`, `webp` and `gif`.

```json
{"schemaVersion":1,"revocations":[{"projectId":"example","version":"1.0.0","reason":"Example revocation","revokedAt":"2026-12-01T00:00:00Z"}]}
```

Omitting `version` revokes the whole project. Revocations are append-only and override project visibility and version availability for downloads and installs. Revoked version metadata remains available for audit and installed-version matching. Public discovery lists `published` projects. `unlisted` projects are addressable by ID and still subject to revocations.
