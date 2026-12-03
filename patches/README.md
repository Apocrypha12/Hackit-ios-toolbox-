# Patch tables

One `<Build>.plist` per iOS build. `Build` inside must equal the filename or
the loader refuses. Every op carries `Expect` bytes; an empty `Expect` is a
hard error because the patch would be unverifiable.

Layout:

```xml
<dict>
  <key>Build</key><string>16G77</string>
  <key>Product</key><string>iPhone10,3</string>
  <key>SHA256</key><string>…</string>
  <key>Description</key><string>nop record signature check</string>
  <key>Patches</key>
  <array>
    <dict>
      <key>Offset</key><integer>4748</integer>
      <key>Expect</key><string>b5006b</string>
      <key>Replace</key><string>1f2003d5</string>
    </dict>
  </array>
</dict>
```

Generate a first draft, then trim to the ops you understand:

```bash
./build/tr4mpass patch-gen old/mobileactivationd new/mobileactivationd \
    16G77 iPhone10,3 patches/16G77.plist
./build/tr4mpass patch-apply --target mnt1/usr/libexec/mobileactivationd \
    --build 16G77 --dry-run
```

Do not commit a table you have not dry-run against a real binary of that build.
