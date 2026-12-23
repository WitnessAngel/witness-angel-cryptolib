# Tests on a physical iOS device

Xcode does not run the tests of a Swift package on a device without a host application ("Tool-hosted testing is
unavailable on device destinations"). This folder holds an empty application and a test target which compiles the
sources of `../Tests/WAFlightboxTests`: `project.yml` is the specification, from which `xcodegen` generates
`WAFlightboxTestHost.xcodeproj` (not committed). A build phase copies into the application the files which the tests
read (the golden cases, the device profile samples and the README with this test's source), as the sources are not on
the device: `TestFixtures.repositoryDirectory` uses that copy when it exists.

```sh
brew install xcodegen
bash ../build_xcframework.sh    # if build/xcframework/test-support does not exist yet
xcodegen generate
WA_FLIGHTBOX_FFI_VARIANT=test-support xcodebuild test -project WAFlightboxTestHost.xcodeproj \
    -scheme WAFlightboxHosted -destination "id=<device UDID, see `xcrun devicectl list devices`>" \
    -allowProvisioningUpdates DEVELOPMENT_TEAM=<team ID>
```

The device must be unlocked, trusted, with Developer Mode on, and Xcode signed in to the team, which creates the
development certificate, the App ID `com.prolifik.WAFlightboxTestHost` and registers the device on first use.
The simulator needs none of this: use `-destination "platform=iOS Simulator,name=iPhone 17"`.

Result: 85 tests pass on an iPhone SE (2nd generation, iPhone12,8) with iOS 26.6.1 (Xcode 27.3, 2026-12-23).
