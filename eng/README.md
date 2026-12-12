# Engineering checks

Run the installer mock suite from the repository root:

```sh
PWSh=/path/to/pwsh ~/.vael/bin/vjs eng/installers.test.vts
```

Requires Linux, Bash, PowerShell 7+, GNU tar, sha256sum, strip, truncate, unzip,
and an existing `target/debug/vaelway`.
The suite copies and strips that real binary to fit the 256 MiB payload limit,
serves release-format archives and checksums over an ephemeral loopback HTTP
server, and checks environment, CLI precedence, checksum rejection, and archive
safety. All scratch data lives under `target/` and is removed in `finally`.

The suite uses native `ln` and streaming `sha256sum` because VaelJS alpha.15
lacks `fs.promises.link` and limits a single crypto hash update. HTTP responses
use bounded chunks to stay below its 16 MiB socket-write cap. No installer
depends on VaelJS.
