# Installing the CLI from a ZIP

Use a build for your OS and processor only. The initial candidate targets Intel Macs running macOS 15.8.5. Other builds are for testing. Rust is unnecessary at runtime.

1. Obtain the ZIP and its matching checksum from a trusted source. Run `shasum -a 256 -c filename.zip.sha256` beside both files, replacing the filename. On Linux use `sha256sum -c`. On Windows compare `(Get-FileHash filename.zip -Algorithm SHA256).Hash` with the first field in the checksum file. A checksum alone cannot authenticate the publisher. Stop on a mismatch or an unexpected security warning.
2. Extract into a new directory. On macOS or Linux run `chmod +x cookie-inspector` inside it. Run `./cookie-inspector --version` (Windows PowerShell uses `.\cookie-inspector.exe --version`). Follow QUICKSTART.md using this executable in place of the source build.
3. For updates keep the old directory intact. Switch your PATH to the new directory after testing. To roll back, restore the previous PATH and verify the version again. Keep input files and snapshots outside both directories.
