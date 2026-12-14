# Whose desktop

Run `cargo run --locked --manifest-path desktop/Cargo.toml` from a graphical Linux session with a current stable Rust toolchain. The GPUI package has its own lockfile and build directory. It enables X11 and Wayland and needs a working graphics driver. The first build compiles the rendering stack. Use `-j 2` on memory-constrained machines.

## Finding a listener

Press **1** for Ports, **2** for Outbound, **3** for Sessions or **4** for Sweep. Expand worktrees in the table or select a launcher in the sidebar. The theme button switches between light and graphite. Click a column header to sort and click again to reverse it.

Press **/** and type a filter. Try `:3000`, `proc:node repo:api`, `state:close_wait` or `status:running`. Enter finishes editing. Escape clears the search while editing. Outside search it closes the filter menu or inspector. Use the arrow keys or **j/k** to select rows. Enter outside search toggles the inspector. Space pauses and resumes polling.

The desktop reads the same redacted overview as the dashboard. It samples again two seconds after each scan. Receive and send rates need consecutive samples. Sweep shows preview candidates matched to current listeners. The desktop builds its palette and icons from the web dashboard source files.

## Stopping a listener

Select **Review stop…** in the inspector to see the listener and descendant PIDs. Cancel with Escape. Only **Stop processes** confirms. Whose checks the binding, process start times, descendants and policy again before sending signals. Shared or unknown bindings cannot be stopped here. The desktop has no force or secret-display option.

## Checks

Run the repository checks and the following from the repository root. The Linux integration test starts a temporary Python listener and needs a normal network namespace.

```sh
cargo fmt --manifest-path desktop/Cargo.toml --check
cargo clippy --manifest-path desktop/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path desktop/Cargo.toml
```
