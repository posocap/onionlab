<p align="center">
  <img src="assets/hero.png" alt="onionlab" width="100%">
</p>

# onionlab

**Turn a fresh Linux VPS into a hardened Tor onion service — in one command, downloading nothing on the server.**

onionlab installs a dedicated Tor v3 onion service and a small web app behind
it, then hardens the host, on Debian/Ubuntu and Fedora/Rocky. It is built for
operators who need the service to be **anonymous, stealthy, and self-contained**:
the server reveals nothing about what it runs — not to its hosting provider, not
to a port scan, and not to anyone inspecting the box.

> **Live demo** (open in Tor Browser): `http://ason6k2pfypgmc2eie7dcnher77ixbx5q5vivju36cwpn424r2fmgwqd.onion`

## Why it's different

- **Nothing identifiable on the box.** Every system-level name is generated
  per install — the service users, systemd units, firewall table, SELinux
  module, install paths and the admin command all get a random, neutral name.
  Two installs look nothing alike, and nothing on disk or in `ps`, `ss`,
  `systemctl`, or the user list names this software.
- **No downloads on the server.** Build a signed, offline package bundle on
  *your own* computer (through Tor, mixed with decoy packages), copy it over,
  and the server installs with **zero network fetches** — its provider never
  sees it reach for Tor or a package mirror. Updates, when enabled, go through a
  short-lived Tor client too.
- **The app is boxed in.** It listens only on a Unix socket that Tor opens;
  it has no network access, no TCP port, and sends no server banner, version,
  or clock. Responses carry a strict, scripts-off Content-Security-Policy, so
  the default site works at Tor Browser's "Safest" level.
- **Stealthy transport.** PoW DoS defense, per-circuit rate limiting, and
  bridges with automatic failover (so the provider doesn't even see Tor).
- **Real host hardening.** Key-only SSH, an inbound default-deny firewall with
  an egress allow-list, kernel and crash-dump hardening, volatile logs, no
  LLMNR/mDNS, and SELinux left enforcing (Tor runs confined in its own domain).

## How it fits together

<p align="center">
  <img src="assets/architecture.png" alt="Tor talks to the web app over a Unix socket inside a hardened host" width="100%">
</p>

## The default web app

A small, dependency-free site with captcha-protected sign-up and sign-in:

- A **no-JavaScript captcha** (click the open shape) whose look *and* markup are
  randomized per install, so it can't be fingerprinted back to this software.
- Sign-in by **password, public key (OpenPGP or SSH), both, or either**, with
  no e-mail and no personal data stored.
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

Requirements: a fresh VPS running Debian 13 / Ubuntu 24.04 / Fedora (best on a
real VM, not a container plan), with SSH key login already working.

## Responsible use

onionlab is a privacy and anti-censorship tool: it helps people run a legitimate
service anonymously and resist surveillance and deanonymization. Run it only on
infrastructure you are authorized to administer, and use it lawfully.

## License

See [LICENSE](LICENSE).
