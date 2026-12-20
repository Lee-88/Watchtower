# Publishing Watchtower

The public release history begins with [1.4.0](https://github.com/Lee-88/Watchtower/releases/tag/v1.4.0). The portable Windows ZIP contains the runtime, browser add-ons, guides and third-party notices. The matching source ZIP is generated from the tagged Git tree.

## Prepare a release

1. Fetch the latest main branch and review incoming changes. Keep the README banner reference first and use the approved `banner.jpeg`. Set a new three-part version in the project, both browser manifests and release documentation. Prepare `docs/Release-VERSION.md` using the three-part version in the filename.
2. Use a fresh output directory. Run `.\Build.ps1 -CheckUpdates -VerifyDesktop` and `node Tests/CookieWorker.js`. Builds stay local.
3. Review tracked and new files. Inspect the Windows ZIP, including its file list and checksums. Exclude runtime data, private paths, user settings, logs, browser data, previews, credentials and local SDK files. A pattern check alone cannot guarantee a clean release.
4. From the maintainer checkout, run `.\Publish.ps1 -PrepareOnly` to create the local commit, tag and source archive. Review the exact source tree, archive and release notes before publishing.

## Publish and verify

Only publish a release with the owner’s approval. Use the trusted main checkout with Git Credential Manager configured for GitHub. Run `.\Publish.ps1 -Resume` to push main and the tag together, upload both archives to a draft, check sizes and SHA-256 digests and publish. Check the public release page and compare both asset digests with the local files. Keep older releases available.

If publication is interrupted, inspect the remote refs and draft. Resume only with the same commit and verified archives. Stop if any digest differs. Never move a published tag or replace a published asset. Ship corrections under a new version.
