# Contributing to BigFirewall

Visual profile: BigLinux

## Layout

| Path | Owns |
|---|---|
| `crates/bigfirewall-core/src/config.rs` | `firewall.toml` and `raw/*.nft`: reading, validation, the service catalog |
| `crates/bigfirewall-core/src/ruleset.rs` | The nftables batch a validated configuration becomes |
| `crates/bigfirewall-core/src/lan.rs` | The local network, from `ip -json -details address` |
| `crates/bigfirewall-core/src/store.rs` | Generations and the confirmed and pending pointers in `/var/lib/bigfirewall` |
| `crates/bigfirewall-core/src/apply.rs` | The guarded apply, confirm, rollback, restore, boot and safe mode |
| `crates/bigfirewall-core/src/system.rs` | The programs it runs (nft, ip, systemd-run, systemctl) and the `System` seam tests replace |
| `crates/bigfirewall-core/src/translation.rs` | gettext setup and the `tr!` and `ntr!` macros every message goes through |
| `crates/bigfirewall-cli/src/main.rs` | The `bigfirewall` command |
| `crates/bigfirewall-gtk/src/` | The window (`bigfirewall-gtk`): Overview, Rules with the editor and the nftables Lens, and the review with its countdown |
| `crates/bigfirewall-gtk/src/admin.rs` | The only way the window gets root: `pkexec bigfirewall …` |
| `locale/` | `bigfirewall.pot` and one `<language>.po` per language; `update.sh` extracts and merges them |
| `crates/bigfirewall-core/services.toml` | Built-in services a rule names with `service =` |
| `crates/bigfirewall-core/default-firewall.toml` | The configuration `bigfirewall init` writes |
| `usr/lib/systemd/system/bigfirewall.service` | Loads the confirmed generation before the network starts |
| `usr/lib/systemd/system/nftables.service.d/bigfirewall.conf` | Loads the rules again after `nftables.service` flushes the ruleset |
| `usr/lib/NetworkManager/dispatcher.d/50-bigfirewall` | Refreshes the local network when a connection changes |
| `usr/share/` | The desktop entry, icon, AppStream metadata and the polkit action `org.communitybig.bigfirewall.manage` |
| `pkgbuild/` | The package recipe and its install hooks |

## Glossary

Use one term per concept, in code, messages and documents.

| Term | Meaning |
|---|---|
| generation | One applied configuration, stored with the batch it compiled to. Not "version" or "snapshot". |
| confirmed | The generation boot loads. |
| pending | The generation loaded and waiting for confirmation. |
| guard | The transient systemd timer `bigfirewall-guard` that runs `bigfirewall rollback --if-pending <n>`. |
| rollback | Loading the confirmed generation again while one is pending. |
| restore | Loading an older generation, guarded like an apply. |
| safe rules | The fixed ruleset of `bigfirewall safe` and `bigfirewall.safe=1`. Not "panic". |
| safe mode | The state after `bigfirewall safe`: the safe rules load at every boot until a change is confirmed. |
| batch | Text handed to `nft -f`, committed by the kernel whole or not at all. |
| raw block | A file in `raw/` with hand-written nftables and its anchor. |
| anchor | Where a raw block goes: `table`, `input.start`, `input.end`, `forward.start`, `forward.end`, `output.start`, `output.end`. |
| place | A peer of a rule: `any`, `lan`, addresses, or `@set`. |
| lan | The networks of the Ethernet and Wi-Fi links (and bridges, bonds and VLANs over them), in the sets `lan_v4` and `lan_v6`. |

## Rules

- Write only `table inet bigfirewall`. Never emit `flush ruleset` or touch another table, because Docker, libvirt and VPNs keep their rules there.
- Parse every configuration value into a typed value in `config.rs` before it reaches nftables text. The compiler must only format validated values, so no value can inject syntax.
- Arm the guard before loading a change, and load nothing when arming fails. The guard is what returns access when the session that applied the change is gone.
- Keep the local network out of stored generations and add it with `ruleset::loadable` at load time. A stored address list would bring back the network the change was made on.
- Keep the default forward policy `accept`. In nftables a drop in any table wins, so a closed forward chain stops the traffic of containers and virtual machines.
- Run programs through `system::run`; `clippy.toml` refuses `Command::new` elsewhere.
- Hold `Store::lock` for every operation that changes the state, so an apply, a confirmation and the guard never interleave.
- Give the window no privilege of its own. It runs the installed `bigfirewall` through `pkexec`, so every change it makes is one a person could type and is guarded the same way.
- Write every message a person reads in English inside `tr!` or `ntr!`, with named placeholders. Never build a sentence from translated fragments, because word order differs between languages.
- Never let writing a message stop the command: report through `say`, which ignores a closed reader, so a closed window or `| head` cannot interrupt keeping or undoing a change.

## Checks

```sh
cargo fmt --check
cargo clippy --all-targets --config 'build.warnings="deny"'
cargo test
```

`ruleset::tests::kernel_accepts_generated_rulesets` loads every generated batch with
`nft --check` in a new network namespace; it needs unprivileged user namespaces.
Changes to the guard, the boot service or the package hooks are proven in a virtual
machine, never on a machine a person is using.

Translations: run `locale/update.sh` after changing a message, then translate the new
entries in every `locale/*.po` and check each with `msgfmt --check`. The package
compiles the catalogs and merges them into the desktop entry, metainfo and polkit action.

`systemd-exposure.json` pins the highest `systemd-analyze security` score each shipped
unit may reach; raise it only after a security review of the unit.
