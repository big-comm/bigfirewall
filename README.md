# BigFirewall (bigfirewall)

Protect a Linux computer with nftables rules you can read, and never lose the connection over a bad change.

Early development: the command line, the boot service and the window work.

## What it does

- **Rules as plain text.** `/etc/bigfirewall/firewall.toml` names services, places
  (`lan`, addresses, lists) and verdicts; hand-written nftables goes in `raw/*.nft`.
- **Changes undo themselves.** Every apply arms a systemd timer first. Unless you
  confirm within 60 seconds, the previous rules come back, even when your SSH
  session, the terminal or the program dies on the way.
- **Only its own table.** BigFirewall replaces `table inet bigfirewall` in one atomic
  step and leaves the tables of Docker, libvirt and Tailscale alone.
- **The local network follows you.** The `lan` place is the networks of your
  Ethernet and Wi-Fi links, refreshed by NetworkManager when you change networks.
- **Other firewall scripts cannot wipe it.** When `nftables.service` starts with
  `flush ruleset`, BigFirewall loads its rules again right after.
- **Every applied change is kept.** Generations can be listed and loaded again.

## Install

On BigCommunity, with the repository that provides `bigfirewall` enabled:

```sh
sudo pacman -Syu bigfirewall
```

The package conflicts with firewalld and ufw, which manage the same netfilter hooks;
pacman offers to remove them.

## Use it

Open **Firewall** from the applications menu. The overview says whether this
computer is protected and who can reach it; **Rules** lists your rules as sentences
and, with Ctrl+L, the nftables each one becomes. Changes are reviewed before they
apply, and after applying you have a minute to keep them: the window asks for the
administrator password once, and if you do not answer, the previous rules come back.

From a terminal:

```sh
sudo bigfirewall init
bigfirewall check
sudo bigfirewall apply
```

`init` writes desktop defaults: incoming connections are dropped, except replies,
ping, IPv6 essentials, mDNS from the local network, and traffic from containers,
virtual machines and Tailscale. `apply` asks you to type `yes`; any other answer, or
none, brings the previous rules back. Over SSH it does not ask, since an answer typed
in the same session proves nothing: confirm from a new connection with
`sudo bigfirewall confirm`.

A rule:

```toml
[[rule]]
id = "ssh-lan"
action = "accept"
service = "ssh"
from = "lan"
```

Other commands: `bigfirewall compile` prints the nftables a configuration becomes,
`status` and `history` show what is loaded and kept, `restore <n>` loads an older
generation, and `rollback` undoes a change that waits for confirmation.

## If you lose access

- Wait: an unconfirmed change undoes itself when its timer ends.
- On the console, `sudo bigfirewall safe` loads rules that only let in replies, ping,
  containers, virtual machines and SSH from private networks and Tailscale. They
  stay, across reboots, until you confirm a change.
- Add `bigfirewall.safe=1` to the kernel command line to boot with those rules.
- Otherwise a reboot loads the last confirmed generation, or the safe rules when it
  cannot be loaded.

## Build from source

```sh
cargo build --release
cargo test
```

The tests check every generated ruleset with the running kernel in a throwaway
network namespace, which needs unprivileged user namespaces. Workflow, layout and
terms: [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT, see [LICENSE](LICENSE).
