# Watchtower release workflow

Use this Git working tree for future Watchtower updates. Keep the running recorder open and build each new version locally alongside it. Set a higher three-part Version in Watchtower.csproj and update the guides. Review the changes for private information, then run Build.ps1 -VerifyDesktop -CheckUpdates. Keep automatic publishing disabled. Do not push commits or tags, upload assets, or publish a release unless the user explicitly requests it for that update. For an authorized release, run Publish.ps1 manually after verification. Confirm the GitHub release assets and their SHA-256 digests before reporting success.

Keep personal settings, event logs, credentials, packet data, previews, local SDK files and build directories out of Git. Never replace an existing release or force-push a tag. See docs/Releases.md for recovery.

Before editing, fetch origin and integrate any changes on main, including uploads made on GitHub. Preserve the owner’s README image, its path and its placement above the title. Keep the installation link near the top. Keep ![Watchtower](banner.jpeg) on the first line of README.md.
