<p align="center">
  <img src="brand/grove-logo.svg" width="96" alt="Grove logo: three trees whose roots meet underground">
</p>

<h1 align="center">Grove</h1>
<p align="center"><b>Decentralized Internet.</b></p>

Grove lets you host websites straight from your own computer, and open other people's sites straight from theirs, with no
hosting company, no domain registrar and no central server in between.

- **Your computer is your server.** A site is a folder of files, or any server running on your computer (PHP, Node, Python…).
- **A site's address is its owner's key.** Every site has an ed25519 key; its address is that key (52 letters and digits),
  under the endings `.d` and `.dec`. Nobody can take, sell, block or seize a name, because no one hands names out.
- **Found through the BitTorrent DHT.** Each site's computer publishes "I am here", signed by the site's key, in the BitTorrent
  Mainline DHT: millions of computers, owned by nobody. Only the key's owner can write that record.
- **Proven on every connection.** When you open a site, the computer that answers must prove, on that very connection, that it
  holds the site's key. Nobody in between can stand in for it.
- **One identity: 24 words.** Every key you ever make comes from your 24 words, so the words alone bring back every address.

When the owner's computer is off, the site is off. That is the trade: no one to pay, and no one who can switch you off.

<p align="center">
  <img src="docs/screenshots/explore.png" width="860" alt="Grove's Explore tab: sites on the network with their titles, descriptions, tags, pictures and an Open button">
</p>

> **Status:** early software, Linux only for now. It works between real homes over the public DHT, and has been through
> several rounds of security review, but expect rough edges. Please report what you find.

## Install

You need Linux and an Internet connection. Clone this repository and run the build script:

```bash
git clone https://github.com/boi00boi/grove.git
```

```bash
cd grove && ./build.sh
```

There are no packages to install by hand: `build.sh` does everything, and asks before it changes anything.

1. It checks what the build needs (a C compiler, `pkg-config`, the fontconfig and xkbcommon headers) and offers to install
   what is missing with your system's package manager: **apt** (Debian, Ubuntu, Mint, Pop!_OS), **dnf** (Fedora), **pacman**
   (Arch, Manjaro) or **zypper** (openSUSE). On anything else it tells you what to install.
2. It checks for Rust 1.95 or newer and offers to install or update it with [rustup](https://rustup.rs), Rust's official
   installer (into your home folder, no password).
3. It builds the node and the window from source (a few minutes the first time, seconds after that).
4. It adds **Grove** to your app menu and opens it.

Options: `./build.sh --no-open` (build only), `--yes` (install anything missing without asking), `--remove-menu` (take Grove
out of the app menu). To update, `git pull` and run `./build.sh` again; your sites and settings are kept.

The first time, the window asks you to create your identity: **write down your 24 words and keep them offline**. They are the
only way to get your sites' addresses back on another computer.

## Using Grove

The window starts the node (`grove-node`), which keeps running in the background when you close the window, so your sites
stay online. Where your desktop has a tray (notification area), Grove sits there: open the window, start or stop the node, or
quit.

| Tab | What it does |
| --- | --- |
| **Overview** | The node's state, how the Internet reaches you (with plain notes about your router), `.d`/`.dec` names and HTTPS. |
| **Sites** | Add a folder or a local server as a site. Each gets its own key. On/Off, Edit, tags (up to 21, with colours), Open, Remove. A removed site's address is never reused. |
| **Aliases** | Your own readable names for other people's keys, like bookmarks: `blog.d` opens whatever key you saved as `blog`. |
| **CNAME** | Names under your sites (`docs.<your site>.d`) that open another site: one of yours or anyone's. Signed by your site's key. |
| **Explore** | Sites on the network, with their title, description, icon and picture, ACTIVE or INACTIVE, and a search of the whole network. A site can stay out of Explore (unlisted). |
| **Privacy** | VPN mode, one-hop relay and Tor private mode (below). |
| **Identity** | Your 24 words, a backup file of what this computer knows about your sites (folders, tags, aliases, settings; never your words), and Sign out (this computer forgets the words and your sites, which go offline; you can then create a new identity or restore one). |
| **Settings** | How often the node tells the network it is alive, nodes to join through, time format, theme. |

### Opening sites

Out of the box, sites open in any browser at `http://<key>.localhost:7777/` (each site is its own origin there, keyed by its
address). Press **Set up names** once in the window (it asks for your password) and they open as `http://<name>.d/` and
`http://<name>.dec/` with no port. Grove then answers `.d` and `.dec` names on this computer only, through systemd-resolved; no
other name is touched. If a web server such as nginx or Apache already uses port 80, Grove offers to add one rule to it that
passes only `.d` and `.dec` from this computer to Grove.

**HTTPS:** after the names work, **Set up HTTPS** makes `https://<name>.d/` open with the padlock. Grove keeps its own
certificate authority whose certificate is limited by name constraints to `.d` and `.dec`: it cannot vouch for any other site,
even if its key were stolen. Setup adds it to this computer's list and to Brave, Chrome and Chromium through their policy
files (their menu may then say "managed by your organization": this is the only policy). Restart the browser afterwards.

Both setups can be undone: `grove-node setup-dec --undo` and `grove-node setup-https --undo`, as root.

If `.d` or `.dec` ever became real top-level domains, those real sites would open only with Grove turned off.

### Reaching you behind a home router

The node finds how other computers can reach it and publishes only those addresses:

- **IPv6:** your computer's own global IPv6 addresses (most home routers block incoming IPv6, so it asks the router to open
  the port through UPnP).
- **IPv4:** it asks the router (UPnP) to forward the site port, then publishes your public address. It tells you plainly when
  IPv4 cannot work, for example with carrier-grade NAT.
- **Hole punching:** when the router opens nothing, sites also answer over QUIC. A visitor that cannot connect leaves a sealed
  "knock" in the DHT; the owner's node sends packets toward it, so both routers let the other in. No relay carries your traffic.
  It fails only when both sides are behind strict (symmetric) NATs.
- **Random ports:** each installation picks its own site and DHT ports at random the first time and keeps them, so there is no
  "Grove port" to block.

### Privacy

From fastest to most private, each one a switch in the Privacy tab:

- **VPN mode** (for hosting behind a VPN): the node publishes only the address the network sees (your VPN's), never asks your
  router, never publishes or uses your own IPv6 addresses, and stays silent on the local network.
- **One-hop relay:** your visits go through another Grove node, so the site sees that node's address, not yours. Your node runs
  its own encrypted connection to the site inside the tunnel and checks the owner's proof, so the relay cannot read or change
  what you see; it does learn your address and which site you open. A relay connects only to computers that prove they hold the
  named site's key. *Relay for others* lets your node carry others' visits.
- **Private mode (Tor):** visits leave through Tor's network (SOCKS on 127.0.0.1:9050, or 9150 for Tor Browser), each site on
  its own circuit. Install Tor first (for example `sudo apt install tor`). Slower: about half a second more per new connection.

With the relay or Tor on, a site that cannot be reached that way does not open; Grove never silently falls back to a direct
visit. Pages are then told not to load anything from the ordinary web (which your browser would fetch directly), reporting and
prefetch headers are removed, network search is off, and in Tor mode Explore does not talk to other nodes. Your own sites
always open directly from this computer.

What these do **not** hide: finding a site (the DHT lookup) still goes from your computer, so the DHT nodes near a site's key
can see that your address looked it up; a site's own address is public in its record, by design; and your browser is still
your normal browser, so a page could still send it to an ordinary web address on its own (a redirect) or reveal your address
through WebRTC. For full anonymity, also browse with Tor Browser.

## Screenshots

| | |
| --- | --- |
| ![Your sites, each with its own key, folder, tags and an On/Off switch](docs/screenshots/sites.png) | ![Explore in the light theme](docs/screenshots/explore-light.png) |
| **Sites:** each site has its own key (its address), a folder or a local server, tags, and an On/Off switch. | **Explore** (light theme): sites from other people's computers, each checked against its signed record. |
| ![CNAMEs: names under your sites that open another site](docs/screenshots/cname.png) | ![Aliases: your own names for other people's keys](docs/screenshots/aliases.png) |
| **CNAME:** `books.<your site>.d` opens another site, signed by your site's key. | **Aliases:** your own readable names for other people's keys. |
| ![Privacy: Tor private mode, VPN mode and the one-hop relay](docs/screenshots/privacy.png) | ![Identity: your 24 words, backup, and sign out](docs/screenshots/identity.png) |
| **Privacy:** Tor private mode, VPN mode, one-hop relay. | **Identity:** your 24 words, a backup file, and Sign out. |

The screenshots show demo sites on a private test network.

## How it works

- **Keys.** Your 24 words (BIP-39 style) are the seed; site number *n* gets its own ed25519 key from it. The address is the
  public key in z-base-32.
- **Records.** Each site publishes a BEP 44 mutable item in the Mainline DHT, signed by its key: its addresses, whether it is
  on, and when it was signed. Records older than 3 hours are not believed, so an old copy cannot bring a removed site back.
  CNAMEs and tags are separate items signed by the same key.
- **Connections.** TLS 1.3 only, with no server name (SNI) sent: the site is named inside the encrypted connection. The owner
  signs the connection's TLS exporter secret with the site's key, and the visitor checks it before sending anything of its
  own (no path, no cookie). The node's own certificate is new at every start.
- **Explore and search.** Nodes with sites announce themselves in the DHT and exchange the keys they know; every key is then
  checked against its own signed record, so a lying node adds nothing. Each site posts a small signed entry (title,
  description, tags, keywords) to the nodes that hold its words. Postings carry a proof of work (SHA-256 and Argon2id) and
  per-network quotas, so flooding the index is expensive.
- **Network identity.** Like Bitcoin's magic bytes, 16 fixed bytes (`node/src/net.rs`) and a protocol version are mixed into
  every DHT id, signature and message. The code is free to copy; a copy that changes them is a separate network, a copy that
  keeps them joins this one.
- **Starting with no servers.** Every node saves the DHT nodes and Grove nodes it has met and starts from them next time,
  besides BitTorrent's usual start-up servers. Nodes on the same local network also find each other by multicast. You can add
  a friend's node by address in Settings.

## Security

Several rounds of review covered cryptography, network input (with fuzzing), the local gateway and API, the root setup steps,
privacy, storage and denial of service. Highlights of the design:

- The window talks to the node only after the node proves it knows the API token (a hash with a fresh nonce), on one connection.
- The API answers only on the gateway's own port, only to localhost names, and only with the token.
- A site cannot read your other sites' storage, cannot make the browser ask for a password as if from Grove, cannot install a
  service worker, and does not learn which site you came from. A name that ever pointed to another site opens by the site's
  key from then on, so no site inherits another's cookies. Ordinary web pages cannot make your node connect to a site, embed
  one, or post a form to one.
- Your node folder (`~/.grove`) is readable by you alone; a site folder can never be, contain or sit inside it, and hidden
  files (`.git`, `.env`) are never served, even through a link.
- Connection, request, posting and lookup limits per address and per network everywhere.

Known limits, as in any system with no central control: someone with addresses in many networks can still crowd a popular
search word or a node's connections up to their share; the DHT can be made to withhold one site's record from some visitors
(records cannot be forged, only hidden); and who hosts a site is visible in its record.

Please report security problems privately through GitHub's "Report a vulnerability" on this repository.

## Command line

The window does all of this, but the node also works on its own:

```bash
grove-node init                                   # make your identity (shows your 24 words once)
grove-node site add blog --dir ~/my-site          # a folder of files
grove-node site add shop --backend http://127.0.0.1:8000   # a server on this computer
grove-node site list
grove-node alias add friend.d <their key>         # then open http://friend.d.localhost:7777/
grove-node run                                    # serve your sites and open the gateway on localhost:7777
```

`grove-node run --help` lists the options (`--port`, `--gateway`, `--no-upnp`, `--public-addr`, `--bootstrap`). Every command
takes `--home <folder>` (default `~/.grove`).

**Testing without the Internet:** `grove-node testnet` starts a private DHT on this computer and prints `--bootstrap`
addresses. Run several nodes against it with `--allow-local` (loopback addresses count as reachable), each with its own
`--home`, `--port` and `--public-addr 127.0.0.1:<port>`, and gateway ports at least 2 apart (`--gateway 7801`, `7811`…: each node
also uses the gateway's port + 1, its sites-only port for web servers).
Run the tests with `cargo test` in `node/`.

## Source

```
node/      grove-node: the node (Rust: tokio, hyper, rustls, quinn, mainline)
app/       grove: the window (Rust and Slint)
brand/     the logo
build.sh   build from source, add to the app menu, open
```

## License

[MIT](LICENSE).
