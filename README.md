# IP Authentication with Extended Isolation Forest (Rust + N-API / C-FFI)

## Сборка и запуск Rocket-сервера
```bash
cargo run --release --bin ip-auth-server
```

## Сборка нативного модуля для Node.js / TypeScript
```bash
cargo build --release --lib --features napi-addon
# Linux:
cp target/release/libip_auth_eif.so ./ip_auth_eif.node
# macOS:
# cp target/release/libip_auth_eif.dylib ./ip_auth_eif.node
# Windows:
# copy target\release\ip_auth_eif.dll ip_auth_eif.node
```
