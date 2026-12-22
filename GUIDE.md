# User guide

The full picture, step by step. For the six-step version, see
[QUICKSTART.md](QUICKSTART.md).

- [1. How it works: two machines](#1-how-it-works-two-machines)
- [2. What you get by default](#2-what-you-get-by-default)
- [3. Try it on your own computer first](#3-try-it-on-your-own-computer-first)
- [4. Make it yours](#4-make-it-yours)
- [5. Your onion address](#5-your-onion-address)
- [6. Deploy](#6-deploy)
- [7. Change or replace the site later](#7-change-or-replace-the-site-later)
- [8. Day-to-day on the server](#8-day-to-day-on-the-server)
- [9. Where things live](#9-where-things-live)

## 1. How it works: two machines

| your computer | the server |
|---|---|
| holds your copy of this folder | receives a copy of the folder |
| you customize the site here (`wizard.py`) | `install.sh` sets everything up |
| you preview the site here | tor publishes the `.onion` address |
| the **offline bundle** is built here (all packages the server needs) | it downloads nothing itself |
| custom addresses are generated here | the key is only copied there |

You never edit anything on the server. You change your copy, then copy it
over again and re-run `install.sh`; the address stays the same.

## 2. What you get by default

Out of the box the server runs a small **demo website**:

- **Home page:** "Hello, world.", with *Sign up* and *Sign in* links.
- **Sign up:** username, password (at least 10 characters), repeat
  password, and a **captcha**: click the shape that differs (the one with a
  gap, or on some sites the only unbroken one). Each installation gets its
  own captcha look *and* its own HTML, so nothing ties two sites together.
- **Sign in:** username, password and the captcha. After signing in you see
  your account page, and you can sign out.
- **Accounts:** stored in a small database on the server, with
  passwords hashed with scrypt. No e-mail addresses and no IP addresses are
  stored. Repeated wrong passwords slow that account down.

The wizard can switch the demo to **key sign-in** (OpenPGP or SSH key),
**password + key**, or **either**, and to **random usernames** (see
"Accounts" in section 4).

Around it, without any setup:

- **DoS protection:**
  - tor's proof-of-work defense, which makes flooding the address expensive
  - limits on introductions, streams and requests per Tor circuit
  - a cap on connections, and deadlines against slow attackers
- **The app is locked down:** it cannot reach the internet, other local
  users cannot reach it, and it sends no software banner or clock.
- **The server is hardened:** firewall, key-only SSH, kernel settings,
  logs in memory only, daily updates through Tor.

The demo is a starting point. Replace it with your own site (section 7).

## 3. Try it on your own computer first

You need Python 3.9 or newer.

```sh
python3 wizard.py preview
```

Open `http://127.0.0.1:8080` in any browser and try signing up and signing
in. Nothing here touches Tor or the network. Accounts made during a preview
are thrown away when you stop it (Ctrl+C).

## 4. Make it yours

The easiest way is to run `python3 wizard.py` and answer its questions. It
writes `config/onionlab.ini`, which you can also edit by hand; every setting
in it is explained in the file. After any change:

```sh
python3 wizard.py check      # finds mistakes before you deploy
python3 wizard.py preview    # look at the result
```

### The site's name and look

| change | how |
|---|---|
| the title | `[app] title = My Site` |
| colors and fonts | copy `app/onionlab_app/static/style.css` to `site/static/style.css` and edit it |
| a page's layout | copy a template from `app/onionlab_app/templates/` to `site/templates/` and edit it (yours wins) |

### What the site is

`[app] site =`:

| value | you get |
|---|---|
| `demo` | the demo above: home, sign-up, sign-in, account |
| `static` | plain web pages: put your `.html`, `.css` and images in `site/static/` |
| `my_site:create_app` | your own Python web app (WSGI) in `site/my_site.py`; the wizard creates a starter file |

### Putting your own server behind onionlab (PHP, Node, anything)

onionlab's own web app is Python, but **the onion does not have to be**. Set
`[app] backend` and tor forwards the onion straight to a server you already
run — nginx + PHP-FPM for a Laravel application, Node, Django, whatever:

```ini
[app]
backend = unix:/run/php-fpm/web.sock     ; your server's Unix socket
; or
backend = 127.0.0.1:8080                 ; your server's loopback port
```

onionlab then does **not** start its own web app. You still get everything
else: the dedicated tor instance, the onion address and client authorization,
PoW and bridges, the default-deny firewall, key-only SSH, kernel and log
hardening, the watchdog and the Tor-only updates.

Only loopback addresses and absolute socket paths are accepted — a backend on
any other address would be reachable from outside the machine, which would
defeat the point.

**One honest caveat:** onionlab's sandbox (no network, no filesystem, strict
CSP, no server banner) applies to *its* app. Your server is yours to confine —
bind it to loopback or a Unix socket only, keep it from making its own outbound
connections, and strip version banners, or it can undo the anonymity the rest
of the system provides.

**A second one, about the kernel:** the sandbox's network block
(`IPAddressDeny=any`) is enforced by systemd through cgroup BPF. It needs
cgroup v2 and a kernel built with `CONFIG_CGROUP_BPF` (Linux 5.7+; some
provider and container kernels leave it out, and rootless containers cannot
use it at all). Where it is missing, systemd accepts the setting and silently
does not apply it — so onionlab checks: `status` reports
`the app's network sandbox (IPAddressDeny) is NOT enforced by this kernel`
rather than pretending. The firewall's egress allow-list, which permits
outbound traffic only from tor's and the updater's own user ids, covers the
same ground at the packet level and does not depend on BPF; keep
`[host] firewall = yes` on any kernel that cannot enforce the first.

### Captcha

`[captcha] provider =`:

| value | what it is |
|---|---|
| `circle` | click the shape with a gap (default) |
| `simple` | type the characters in a picture |
| `none` | no captcha (not recommended) |
| `my_captcha:MyCaptcha` | your own, in `site/my_captcha.py` (the wizard creates a starter file) |

The built-in `circle` captcha draws its whole look at random for each
installation: shapes, colours, background, picture size, outline width,
shape size and number, gap size, clutter, the task (click the *open* shape
or the only *closed* one) and the instruction text. Its HTML elements,
their order, the image URL, the form field names and even the way the PNG
is compressed are always unique per installation, so a visitor or crawler
cannot tell that two sites use this software.

To choose the look yourself, run `python3 wizard.py` and pick **custom**
at "Captcha look?": it asks for each setting (Enter leaves one to chance)
and copies your own background picture (a PNG) into
`site/captcha/background.png`, which is deployed with your site. The same
settings can be typed into `[captcha]` in `config/onionlab.ini`; the
comments there list every option. `python3 wizard.py preview` shows the
result.

### Accounts

`[auth] backend =` `sqlite` (built in), `none` (no accounts), or your own
(`my_auth:MyAuth`, starter file from the wizard).

With the built-in backend, `[auth] login` chooses how people sign in
(the wizard asks):

| `login =` | sign-up asks for | sign-in |
|---|---|---|
| `password` | a password | username + password |
| `key` | a public key (OpenPGP or SSH), then a signature to prove it is theirs | username, then they sign a short text with their key |
| `both` | a password and a key | password, then the signed text (two factors) |
| `either` | a password, a key, or both | with a password, or leave it empty and sign with the key |

Signing uses tools people already have; the page shows the exact command:

```sh
gpg --clearsign challenge.txt                           # OpenPGP: paste challenge.txt.asc
ssh-keygen -Y sign -f ~/.ssh/id_ed25519 -n CODE challenge.txt   # SSH: paste challenge.txt.sig
```

Accepted keys: OpenPGP Ed25519 (GnuPG's default) or RSA, and SSH ed25519
or RSA. Only the public key is stored; the text to sign works once and
expires after 10 minutes, and asking for it never reveals whether a
username exists.

`[auth] usernames` chooses where usernames come from: `custom` (people pick
their own), `suggested` (a random one such as `quietotter4821`, two words
and a number, is filled in and may be changed) or `assigned` (a random one
is given and must be used; "another" offers a new one). Put your own word
list in `site/` and name it in `username_words =` to change the words.

How to write your own site, captcha or account system, and the rules your
code must follow to stay anonymous, are in [site/README.md](site/README.md).

## 5. Your onion address

Three choices, all offered by the wizard:

1. **Random:** tor makes one at the first install.
2. **Custom:** `python3 wizard.py vanity mysite` searches for an address
   that starts with `mysite`. Each extra character takes about 32 times
   longer: 5–6 characters take seconds to minutes, 7 about an hour, 8 a day
   or more. Then run the wizard and choose "existing".
3. **One you already have**, from mkp224o or a backup: choose "existing" in
   the wizard and give its folder.

For choices 2 and 3 the key ends up in `identity/<address>.onion/`, and the
config names it:

```ini
[tor]
identity = identity/mysite….onion
```

That folder **is** the address: whoever has it can run your site. It is
never committed to git. Keep a copy offline. When you deploy, it travels
with the folder; after a successful install the installer deletes every
key folder in the server's copy of `identity/` (tor keeps its own copy), and
later installs keep the installed address. The setting must name a folder
inside the repository; if it names one that does not exist (a typo, say),
the installer stops instead of quietly keeping the old address. To check
which address the config will use:

```sh
python3 wizard.py check      # prints "onion address: ..."
```

## 6. Deploy

### Before the first deployment

- **SSH key login to the server.** The installer switches password logins
  off for good, so a key must work first (`ssh-copy-id root@SERVER`).
- **The offline bundle**, built on your computer for the server's exact
  system and version:

  ```sh
  ssh root@SERVER 'grep -E "^(ID|VERSION_ID)=" /etc/os-release'   # e.g. debian, 13
  python3 wizard.py bundle --target debian:13
  ```

  It needs `podman` or `docker`, downloads through your local Tor if it is
  running, and signs the bundle with your SSH key (`~/.ssh/id_ed25519` by
  default; `--sign-key` for another). The server only accepts a bundle
  signed by a key that can log in to it.

### Copy and install

```sh
rsync -a --delete --exclude .git --exclude .env --exclude ".env.*" --exclude "*.bak" ./ root@SERVER:onionlab/
ssh root@SERVER
cd onionlab && ./install.sh
```

The installer shows what it will do and asks once (`-y` skips the
question). It prints your address at the end. Open it in Tor Browser.

If it stops, the message says why and what to do. Flags that accept a
weaker setup on purpose are listed in [README.md](README.md).

### Do not let your login and your onion appear at the same moment

Someone watching the hosting network sees when you logged in; someone
watching the onion directories sees when a new service appeared. If both
happen within the same minute, the two halves point at each other.

Two settings keep them apart. `python3 wizard.py` asks for both, so you
need not edit anything by hand; this is what it writes into
`config/onionlab.ini`:

```ini
[tor]
publish_delay = random 1h-24h
```

The install then stops short of publishing: tor creates the service key and
its address, and makes **no network connection at all** — no guard, no
directory fetch, no descriptor — until the go-live time it picked. Log out
when the install finishes; the watchdog publishes the service later, with
nobody connected.

```sh
sudo <instance> status      # shows the go-live time while it waits
sudo <instance> publish --now   # go live early, if you change your mind
```

A fixed `publish_delay = 6h` works too. Re-running `install.sh` while the
service waits keeps the same go-live time, and a service that is already
live is never pulled back off the network.

### Connect over Tor, so the provider never sees your address

The install and every later login can run through Tor. Nothing on the
server has to change: start Tor on your own machine (Tor Browser is enough)
and send SSH through its SOCKS port.

```sh
# ~/.ssh/config on your computer
Host myserver
    HostName 198.51.100.10
    User root
    ProxyCommand nc -X 5 -x 127.0.0.1:9050 %h %p
    # Tor Browser listens on 9150 instead of 9050.
```

Then `ssh myserver`, `rsync -a ./ myserver:onionlab/` and
`wizard.py bundle` all go through Tor. Your hosting provider sees a login
from a Tor exit node instead of from your home or office, and your own
network sees Tor traffic rather than a connection to this server.

Two things to know: the provider can still tell that *someone* logged in
over Tor, and `ssh_allow_from` (below) cannot be narrowed to a home
address once you connect from exit nodes — leave it empty, or list nothing
you cannot reach.

### SSH with no port on the internet at all

```ini
[host]
ssh_onion = yes
```

The server then gets a **second** onion address — its own key, sharing
nothing with the site — whose only port forwards to sshd on loopback. It
always requires a client key, which the install prints once:

```
  SSH over Tor  : ssh -o ProxyCommand='nc -X 5 -x 127.0.0.1:9050 %h %p' root@<addr>.onion

    <addr-without-.onion>:descriptor:x25519:<private key>
```

Put that line in your tor's `ClientOnionAuthDir` as `admin1.auth_private`
(Tor Browser: `~/.tor-browser/.../TorBrowser/Data/Tor/onion-auth/`; a
system tor: `/var/lib/tor/onion_auth/`), then log in with the command
above. Without that key the address answers nobody: it cannot even be
probed.

Now the hosting provider sees no SSH login at all — only Tor traffic, and
with `bridges` not even that.

onionlab does **not** close port 22 for you: being locked out of a remote
server is worse than an open port. Once a login over the onion works,
close it yourself — in the provider's own firewall, or by setting
`ssh_allow_from` to a network you keep for emergencies. Check with:

```sh
sudo <instance> status      # shows the administration onion and its client count
```

One caveat with `publish_delay`: both services wait together, so the
administration onion is not reachable until go-live either. Keep port 22
open until then.

### Two smaller leaks the install closes

Both are in `[host]`, and `python3 wizard.py` asks for both.

```ini
[host]
dns = encrypted
old_logs = purge
```

**Name lookups.** Whatever your image or your provider's DHCP configured, a
server normally resolves names in cleartext to a resolver the provider chose
or can watch. That tells them which hosts this machine looks up. With
`dns = encrypted` (the default) every query leaves inside TLS, to a resolver
whose certificate name is checked, with no cleartext fallback behind your
back; the network sees that there is DNS traffic and nothing else. Name the
resolvers in `dns_servers` as `ADDRESS#HOSTNAME` — the hostname is what the
certificate must match, so an entry without one is refused.

If TLS to those resolvers does not work (port 853 blocked is the usual
reason), the install does *not* leave the machine unable to resolve: it puts
the previous resolvers back, says so, and `status` keeps saying so until you
either fix the resolvers or choose `dns = plain` deliberately. `dns = off`
turns name resolution off entirely — sound with an offline bundle, since the
install downloads nothing and updates resolve at the Tor exit, but the clock
daemon and any backend of your own lose lookups too.

**Logs from before onionlab.** `volatile_logs` keeps new logs in memory, but
a server that has been up for a while already has a persistent journal on
disk — often gigabytes of it, holding the machine's history from before
onionlab existed on it, including the login that installed it. Once logging
is memory-only those files protect nobody. `old_logs = purge` (the default)
deletes `/var/log/journal`; `keep` leaves it, and then both the install and
every `status` run remind you how much is sitting there. `--purge-old-logs`
and `--keep-old-logs` on `install.sh` override the setting for one run and
are written back, so the next run agrees with you.

## 7. Change or replace the site later

Any change, small or large, works the same way:

1. Change your copy on your computer (section 4).
2. `python3 wizard.py check` and `python3 wizard.py preview`.
3. `rsync -a --delete --exclude .git --exclude .env --exclude ".env.*" --exclude "*.bak" ./ root@SERVER:onionlab/`
4. On the server: `cd onionlab && ./install.sh`

The address and the accounts database stay the same.

To **replace the demo with your real site**:

- **Plain pages:** set `[app] site = static` and put the pages in
  `site/static/`.
- **Your own app:** set `[app] site = my_site:create_app` and write
  `site/my_site.py`. Your app keeps the built-in captcha and accounts if it
  wants them; they are passed to it.
- **Captcha or accounts only:** keep the demo and change just
  `[captcha] provider` or `[auth] backend`.

Rebuild the bundle only when the server's system changes, or about every
few months so its packages are fresh (the server refuses bundles older than
180 days).

## 8. Day-to-day on the server

| task | command |
|---|---|
| is everything fine? | `onionlab status` |
| &nbsp; | *The command is named after your instance — a random name shown at the end of install, so nothing on the box names this software. Below it is written `onionlab`; use the name your install printed.* |
| the address | `onionlab address` |
| make the site private (only people with a key) | `onionlab client-auth add --name alice` |
| list or remove those keys | `onionlab client-auth list`, `onionlab client-auth remove alice` |
| back up the address | `onionlab identity export /root/backup` (copy it off the server, keep it offline) |
| switch to another address | `onionlab identity import identity/<address>.onion/` |
| updates | automatic, daily, through Tor (`onionlab update` to run one now) |
| remove onionlab | `onionlab uninstall` (keeps the address; `--purge` deletes it too), then delete the copied folder (`rm -rf ~/onionlab`) |

A watchdog checks every few minutes and repairs what it safely can: it
restarts tor or the app, restores the firewall, and switches to spare
bridges.

## 9. Where things live

On your computer, in this folder:

| path | what |
|---|---|
| `config/onionlab.ini` | all settings |
| `site/` | your pages, templates, styles and code |
| `identity/` | your onion address key(s), secret, not in git |
| `bundle/` | the offline packages for the server, not in git |

On the server:

| path | what |
|---|---|
| `/var/lib/onionlab-tor/` | the onion address key and tor's state |
| `/var/lib/onionlab-app/` | the accounts database |
| `/etc/onionlab/` | the installed settings |
| `/usr/local/lib/onionlab/` | the installed program |

