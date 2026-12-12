# Bundled Platform Binaries

Place prebuilt native Rust binaries for each supported platform/architecture in
the matching subdirectory:

- `bin/linux-x64/potato-review` and `bin/linux-x64/potato-iac-hardening`
- `bin/linux-arm64/potato-review` and `bin/linux-arm64/potato-iac-hardening`
- `bin/darwin-arm64/potato-review` and `bin/darwin-arm64/potato-iac-hardening`
- `bin/darwin-x64/potato-review` and `bin/darwin-x64/potato-iac-hardening`
- `bin/win32-x64/potato-review.exe` and `bin/win32-x64/potato-iac-hardening.exe`

For local development after running `cargo build --release --workspace` inside
`rust/`, run:

```sh
npm run stage-binaries
```
