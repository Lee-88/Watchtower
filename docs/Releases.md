# Publishing Watchtower

The release history begins at v1.4.0. The private repository holds the source. Each GitHub release includes a portable Windows archive and a matching source archive.

In the maintainer checkout, a successful Build.ps1 for a new version runs desktop verification, commits the application sources, tags the commit and pushes main and the tag together. It then uploads both ZIPs to a draft, checks the sizes and SHA-256 digests returned by GitHub and publishes the release. Previously tagged versions do not auto-publish. Normal development tests and launching the app do not publish anything.

Review the changes first. Only build from the trusted main checkout. Git Credential Manager supplies authentication. The scripts do not save tokens. Keep the repository private. The basic path and credential checks cannot detect every kind of sensitive information.

## Local configuration

The switch is local to each checkout. Inspect it with git config --local --get watchtower.publishUpdates. Enable it with git config --local watchtower.publishUpdates true and disable it by setting the same key to false. Fresh clones default to local builds. Use a Windows PowerShell or PowerShell 7 session with Git on PATH and the .NET 10 SDK. Build.ps1 -GetSdk obtains the SDK when required.

## Interrupted publication

If the tag exists and HEAD still points at the release commit, keep the matching archives in dist and run Publish.ps1 -Resume. It checks the destination and existing assets before finishing the upload. If a digest differs, inspect the draft and original files. Never overwrite a published tag. A later correction needs a higher version. If a build failed before tagging, inspect the build output before retrying with a fresh destination.

## README banner

Keep banner.jpeg alongside README.md and retain the first-line image reference. Pull any edits into the maintainer checkout before building. The build copies the image beside the packaged README. Publication checks for a missing banner and a missing first-line reference.
