<p align="center">
  <img src="assets/hero.png" alt="onionlab" width="100%">
</p>

# onionlab

**Turn a fresh Linux VPS into a hardened Tor onion service — in one command, downloading nothing on the server.**

onionlab is a **modular** installer and runtime. Its job is everything about
setting up a hidden service *securely*: the dedicated Tor instance, the v3
onion address and client authorization, proof-of-work and bridges, the
hardened host, the firewall, key-only SSH, the watchdog and Tor-only updates.
**The web app behind it is yours to choose**: put any backend behind onionlab
(PHP, Node, Django, nginx + PHP-FPM, whatever already runs on the box), or use
the built-in demo, a static site, or your own Python (WSGI) app. You answer a
few questions in a wizard on your own computer, copy the result to a VPS, and
run `sudo ./install.sh`. The server reveals nothing about what it runs: not to
its hosting provider, not to a port scan, and not to anyone inspecting the box.
It supports Debian/Ubuntu and Fedora/Rocky.

> **Live demo** (open in Tor Browser): `http://ason6k2pfypgmc2eie7dcnher77ixbx5q5vivju36cwpn424r2fmgwqd.onion`

![Demo site served by onionlab: P5, a personal philosophy site](docs/demo.png)

*The live demo above: a personal site served by onionlab. Rendered from the page and assets fetched over Tor on Dec 19, 2026.*

## What you get

- **A working onion service from one command.** A dedicated Tor v3 onion
  service plus the web app behind it, set up and started by `install.sh`, with
  the onion address kept across updates (random, or one that starts with a word
  you choose).
- **Zero downloads on the server.** Build a signed, offline package bundle on
  *your own* computer (through Tor, mixed with decoy packages), copy it over,
  and the server installs with **no network fetches** — its provider never sees
  it reach for Tor or a package mirror. Updates, when enabled, go through a
  short-lived Tor client too.
- **Modular: any backend behind it.** Set `[app] backend` to a Unix socket or a
  loopback port and Tor forwards the onion straight to the server you already
  run, while onionlab still does everything else on this list. Or serve the
  built-in site, your own **static site**, or your own **WSGI app**, with your
  own captcha and accounts modules if you want them.
- **A boxed-in app.** onionlab's own app listens only on a Unix socket that Tor
  opens; it has no network access, no TCP port, and sends no server banner,
  version, or clock.
  Responses carry a strict, scripts-off Content-Security-Policy, so the default
  site works at Tor Browser's "Safest" level. (A backend of your own is yours to
  confine: bind it to loopback or a Unix socket and keep it from making outbound
  connections. See [GUIDE.md](GUIDE.md).)
- **Tor hardened against abuse and blocking.** Proof-of-work DoS defense,
  per-circuit rate limiting, and bridges with automatic failover (so the
  provider doesn't even see Tor).
- **Nothing links your login to the service.** `publish_delay` holds a new
  service back for a fixed or random time: tor creates the address but makes no
  network connection at all until then, so the session that set the service up
  and the moment the onion appeared are hours apart. `ssh_onion` puts SSH behind
  its own client-authorized onion, so the provider sees no login at all and
  port 22 need not face the internet.
- **Real host hardening.** Key-only SSH, an inbound default-deny firewall with
  an egress allow-list, kernel and crash-dump hardening, volatile logs, no
  LLMNR/mDNS, and SELinux left enforcing (Tor runs confined in its own domain).
- **Random system-level names.** Service users, systemd units, the firewall
  table, install paths and the admin command are generated per install, so two
  installs look nothing alike from the outside. (Inside the install folder the
  program's own Python packages keep their names, `onionlab_admin` and
  `onionlab_app`, so someone with root on the box can still tell what it is.)

## How it fits together

<p align="center">
  <img src="assets/architecture.png" alt="Tor talks to the web app over a Unix socket inside a hardened host" width="100%">
</p>

## The default web app

A small, dependency-free site with captcha-protected sign-up and sign-in:

- A **no-JavaScript captcha** (click the open shape) whose look *and* markup are
  randomized per install, so it can't be fingerprinted back to this software.
- Sign-in by **password, public key (OpenPGP or SSH), both, or either**, with
  no e-mail and no personal data stored (usernames can be chosen, suggested, or
  assigned at random).
- Or serve your **own static site** or **your own WSGI app** instead — the demo
  is just the default.

## Quick start

Everything happens on **your** computer first; only the last step touches the
server. See **[QUICKSTART.md](QUICKSTART.md)** for the six steps, and
**[GUIDE.md](GUIDE.md)** for the full guide (customizing, your own address,
day-to-day operation).

```sh
git clone https://github.com/posocap/onionlab
cd onionlab
python3 wizard.py        # choose the site, captcha, accounts, hardening; build an offline bundle
# copy this folder to the server, then on the server:
sudo ./install.sh
```

Requirements: a fresh VPS running Debian 13 / Ubuntu 24.04 / Fedora 42+
(best on a real VM, not a container plan), with SSH key login already working.
A newer system is worth choosing: the app's network sandbox needs
`systemd` with cgroup v2 and BPF support (Linux 5.7+, and in practice a
distribution kernel built with `CONFIG_CGROUP_BPF`; `status` says plainly when
it is not enforced, and the firewall's egress allow-list covers that case), and
Fedora 42+ also brings a tor built against an OpenSSL with post-quantum relay
TLS. onionlab installs and reports honestly on older systems; it just protects
you less.

## Responsible use

onionlab is a privacy and anti-censorship tool: it helps people run a legitimate
service anonymously and resist surveillance and deanonymization. Run it only on
infrastructure you are authorized to administer, and use it lawfully.

## License

See [LICENSE](LICENSE).
