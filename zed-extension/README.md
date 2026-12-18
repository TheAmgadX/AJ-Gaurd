# AJ-Gaurd Zed Extension

Thin WASM launcher (`wasm32-wasip1`) that registers the `aj-gaurd` language server for **Python, JavaScript, C, and Go** and spawns the native `aj-gaurd-lsp` binary over `stdio`.

## Local Setup in Zed
1. Install the native LSP binary into `~/.cargo/bin`:
   ```bash
   cargo install --path crates/aj-gaurd-lsp
   ```
2. Build the WASM extension (requires `rustup target add wasm32-wasip1`):
   ```bash
   cd zed-extension && cargo build --release --target wasm32-wasip1
   ```
3. In Zed, run **Extensions: Install Dev Extension** and select the `zed-extension/` directory.
