# AGENTS.md

This file holds what the code does not show you: rules that nothing enforces, traps that look like something else, and settings that live outside the repository.

Before you add a line, check that no reader could learn it from the code, a script or a check. If a check can enforce it, write the check and let its error name the fix. Write rules in English, as they stand today, without dates, issue numbers or how they came about. `git log` keeps the history.

## What must hold

- No lasting identifier of a device or its owner goes on the air, neither in an advertisement nor in a value that another device can read. `scripts/check-schema-privacy-invariant.py` looks for two such shapes, an owner key and a wallet address, and only in the schemas. Everything else is up to you.
- The specification comes first. A change in behavior starts in `specs/`, and a change in the shape of public data starts in `schema/barnard/`. If the code shows that a specification is incomplete, correct the specification first. A schema change that breaks existing readers gets a new version folder, and the old one stays.
- The native packages, in Swift and Kotlin, set how sensing behaves. The Flutter and React Native packages have Bluetooth code of their own that has to follow, and in places it does not yet. When you change how a native package behaves, look at both and say in the pull request what still differs.
- Use the terms Scan, Advertise, Central, Peripheral, GATT and Transport, and no synonyms.

## Building and testing

The test jobs in `native-sdk.yml` and `dart.yml` under `.github/workflows/` are the reference for the commands. Run those for the packages you changed, and all of them before a release. The build of `BarnardCore` for Android in `swift-android.yml` downloads a toolchain of more than a gigabyte, so leave it to CI.

- Swift tests need a full Xcode. With the Command Line Tools they stop with `no such module 'XCTest'`. Set `DEVELOPER_DIR` for your command. Do not run `sudo xcode-select -s`: it changes every other checkout and session on the machine.
- Test Swift with optimization: `swift test -Xswiftc -O` on the Mac, and `SWIFT_OPTIMIZATION_LEVEL=-O` with `xcodebuild` on a simulator. The tests also run a version of the signature math in plain Swift. Without optimization it is about nine times slower, and the suite looks as if it hangs.
- Name a simulator by its UDID. Several can share a name.
- Gradle needs a JDK 17 and the Android SDK. If they are not found, set `JAVA_HOME` and `ANDROID_HOME` for your command. `/usr/bin/java` exists on every Mac, but without a JDK it only prints an error.
- A pull request that changes only Markdown starts no check in most cases. No check is not a green check.

## Releases

A tag, a GitHub release and a publication to Maven Central each need the maintainer's approval. [`RELEASING.md`](RELEASING.md) has the steps, and the places in the beid app that name the version.

## Pull requests

- GitHub does not block a merge here, because `main` has no branch rules. Before a merge, check yourself that every check that applies has passed on the latest commit. The maintainer decides on every merge into `main`.
- `Closes #N` in the description closes the issue when the pull request is merged into `main`. In a commit message it does so as soon as the commit reaches `main`. A merge into another branch closes nothing: link the issue in its Development sidebar, and close it by hand with the evidence. Before a merge, read `closingIssuesReferences` and the commit messages: a mention is not a link, and a link added after the merge closes nothing.
- Name the specification and the schema that a change follows, and say what it means for compatibility and for what goes on the air.
- Use Conventional Commits for commits and titles, such as `fix(android): handle a missing BLUETOOTH_CONNECT permission`.
- Write documents, issues, pull requests and commits in English.
