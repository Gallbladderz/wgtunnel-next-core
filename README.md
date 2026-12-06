# WG Tunnel Next Core

This fork of WG Tunnel Core provides tunnel orchestration, WireGuard and AmneziaWG configuration parsing, DNS and native JNI for WG Tunnel Next on Android. The upstream codebase also provides a JVM backend.

| Module | Purpose |
| --- | --- |
| backend | Tunnel orchestration and routing policy |
| backend-android-jni | Go userspace engine and JNI, plus separately packaged AmneziaWG tools |
| hevtunnel | HEV SOCKS tunnel JNI for Geo Routing and lockdown |
| parser | WireGuard and AmneziaWG configuration parser |

For the Android build, use JDK 21, the Android SDK, NDK 28.2.13676358, and a Linux environment with Git, Make, CMake, curl and flock. Gradle downloads the Go toolchain and applies the platform clock patches.

~~~sh
git submodule update --init --recursive
./gradlew :parser:build :backend:bundleAndroidMainAar :backend-android-jni:assembleRelease :hevtunnel:assembleRelease
~~~

Build the Android app with a matching core checkout using Gradle's composite build. The Gradle coordinates stay compatible with local substitution.

## License and credits

The WG Tunnel Next core derivative is distributed under [GPL-3.0-only](LICENSE). WG Tunnel Core was written by Zane Schepke and contributors. See the [original MIT notice](LICENSES/WG-Tunnel-Core-MIT.txt), [third-party notices](NOTICE) and the licenses in the pinned native submodules. [Upstream WG Tunnel Core](https://github.com/wgtunnel/core).
