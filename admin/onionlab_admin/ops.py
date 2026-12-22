"""Day-2 operations: status, watchdog healing, client auth, updates, uninstall."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import pwd
import re
import sys
import time

from . import bridges, host, identity, offline, tor, torclient
from .common import (SLUG, HS_SSH_DIR, SSH_CLIENTS_DIR, UNIT_UPDATE, UNIT_WATCHDOG, WEB_GROUP, SSHD_DROPIN as SSHD_DROPIN_PATH, exclusive, UPDATE_DIR, APP_DATA_DIR, CLI_PATH, CONFIG_PATH, ETC_DIR, LIB_DIR, LOG_DIR,
                     OPENRC_PERIODIC, OPENRC_SERVICES, STATE_DIR, SYSTEMD_UNITS, TOR_DATA_DIR,
                     TOR_RUN_DIR, TORRC_PATH, UNIT_APP, UNIT_FIREWALL, UNIT_TOR,
                     TIMER_UPDATE, TIMER_WATCHDOG, WATCHDOG_STATE_PATH, Distro, Fatal, Output,
                     Services, chown_tree, in_container, info, load_state, ok, remove_path, run, save_state, selinux_enabled, warn,
                     which, write_file)
from .install import app_check
from .packages import Packages
from .settings import Settings
from .torctl import ControlError, TorControl, wait_published

TOR_RESTART_COOLDOWN = 30 * 60      # never restart tor more often than this
STUCK_GRACE = 20 * 60               # tolerate "not bootstrapped / no descriptor" this long


def _require_root() -> None:
    if os.geteuid() != 0:
        raise Fatal("this command must run as root (sudo onionlab ...)")


def _require_installed(state: dict) -> None:
    if not state.get("version"):
        raise Fatal("onionlab is not installed (run install.sh)")


def _unit(services: Services, systemd_name: str) -> str:
    return systemd_name if services.kind == "systemd" else systemd_name.replace(".service", "")


# ======================================================================= status

class Report:
    def __init__(self, quiet: bool):
        self.quiet = quiet
        self.failures = 0
        self.warnings = 0

    def ok(self, msg):
        if not self.quiet:
            print("  [ ok ] " + msg)

    def warn(self, msg):
        self.warnings += 1
        print("  [warn] " + msg)

    def fail(self, msg):
        self.failures += 1
        print("  [FAIL] " + msg)

    def note(self, msg):
        if not self.quiet:
            print("  [info] " + msg)


def status(args) -> int:
    _require_root()
    state = load_state()
    _require_installed(state)
    services = Services()
    settings = Settings.load(CONFIG_PATH)
    r = Report(args.quiet)
    if not args.quiet:
        print("onionlab %s status" % state.get("version"))

    # services
    units = [(UNIT_TOR, "tor instance")]
    if settings.backend == "builtin":
        units.append((UNIT_APP, "web app"))
    else:
        r.ok("tor forwards the onion to your own backend (%s)" % settings.backend)
    for unit, what in units:
        name = _unit(services, unit)
        (r.ok if services.is_active(name) else r.fail)("%s (%s) %s" % (
            what, name, "running" if services.is_active(name) else "NOT running"))
    if services.kind == "systemd":
        (r.ok if services.is_active(TIMER_WATCHDOG) else r.warn)(
            "watchdog timer " + ("active" if services.is_active(TIMER_WATCHDOG) else "inactive"))
        if settings.host("auto_updates"):
            (r.ok if services.is_active(TIMER_UPDATE) else r.warn)(
                "update timer " + ("active" if services.is_active(TIMER_UPDATE) else "inactive"))

    # tor, via the local control socket only
    address = tor.onion_address()
    deferred = tor.publication_deferred()
    if deferred:
        due = state.get("publish_at")
        if isinstance(due, (int, float)):
            from .install import _human_delay
            left = due - time.time()
            if left > 0:
                r.ok("NOT published yet: goes live %s (%s from now)"
                     % (time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(due)),
                        _human_delay(left)))
            else:
                r.ok("NOT published yet: due now; the watchdog publishes it within minutes "
                     "(or run: %s publish)" % CLI_PATH)
        else:
            r.warn("NOT published yet and no go-live time recorded; run: %s publish" % CLI_PATH)
    try:
        with TorControl() as ctl:
            running = ctl.version()
            installed = tor.version_string(tor.tor_version())
            if running and not installed.startswith(running.split("-")[0].rstrip(".")):
                r.warn("tor %s is running but %s is installed (restart pending)" % (running, installed))
            else:
                r.ok("tor version %s" % running)
            progress, summary = ctl.bootstrap_progress()
            if deferred:
                r.ok("tor is off the network until this service goes live "
                     "(bootstrap %d%%, by design)" % progress)
            else:
                (r.ok if progress == 100 else r.fail)("bootstrap %d%% (%s)" % (progress, summary))
            circuit = ctl.getinfo("status/circuit-established").get("status/circuit-established")
            if deferred:
                r.ok("no circuits yet (nothing is published yet)")
            else:
                (r.ok if circuit == "1" else r.fail)("circuits " + ("established" if circuit == "1" else "not established"))
            if deferred:
                pass
            elif address and ctl.has_descriptor(address):
                r.ok("onion service descriptor built and published")
            else:
                r.fail("no onion service descriptor")
            if ctl.getconf("UseBridges") == ["1"]:
                r.ok("connected through %d %s bridge(s)" % (len(ctl.getconf("Bridge")),
                                                           settings.bridges_mode))
            socks = ctl.getconf("SocksPort")
            (r.ok if socks in (["0"], []) else r.fail)(
                "SocksPort disabled (service tor carries no client traffic)" if socks in (["0"], [])
                else "SocksPort is enabled: %s" % socks)
    except ControlError as exc:
        r.fail("tor control: %s" % exc)
    if address:
        r.note("address: http://%s" % address)
    if settings.host("ssh_onion"):
        ssh_onion = tor.ssh_onion_address()
        clients = tor.list_clients(SSH_CLIENTS_DIR)
        problems = tor.client_file_problems(SSH_CLIENTS_DIR)
        if not ssh_onion:
            r.fail("[host] ssh_onion is on but the administration onion has no address yet")
        elif problems or not clients:
            r.fail("administration onion %s has no usable client key (%s): it would answer "
                   "anyone with the address" % (ssh_onion, "; ".join(problems) or "none left"))
        else:
            r.ok("SSH reachable over Tor at %s (%d authorized client key(s))"
                 % (ssh_onion, len(clients)))
    elif tor.ssh_onion_address():
        r.warn("an administration (SSH) onion exists on disk but [host] ssh_onion is off; "
               "re-run install.sh to take it out of tor's configuration")
    ssl = tor.openssl_version()
    if tor.pq_link_tls():
        r.ok("post-quantum (X25519+ML-KEM-768) TLS to relays available (OpenSSL %s)"
             % ".".join(map(str, ssl)))
    else:
        r.note("no post-quantum link TLS: tor is linked against OpenSSL %s (needs >= 3.5 and "
               "tor >= 0.4.8.17; e.g. Debian 13, Fedora 42+)" % (".".join(map(str, ssl)) or "?"))
    if selinux_enabled():
        domains = host.service_tor_domains()
        if domains and set(domains) == {"tor_t"}:
            r.ok("SELinux: tor runs confined in tor_t")
        elif domains:
            r.fail("SELinux: tor runs as %s, not tor_t (not confined)" % ", ".join(sorted(set(domains))))
    clients = tor.list_clients()
    r.note("client authorization: %s" % ("%d client(s): %s" % (len(clients), ", ".join(clients))
                                        if clients else "off (anyone with the address can connect)"))
    for problem in tor.client_file_problems():
        r.fail("client authorization file %s" % problem)

    # app
    if settings.backend == "builtin":
        (r.ok if app_check(settings.proxy_protocol) else r.fail)(
            "web app answers on its Unix socket")
    if services.kind == "systemd":
        if host.egress_block_enforced(sys.executable):
            r.ok("app sandbox blocks all non-loopback network access")
        elif in_container():
            r.warn("this container cannot enforce the app's network sandbox (no cgroup BPF)")
        else:
            r.fail("the app's network sandbox (IPAddressDeny) is NOT enforced by this kernel")

    # host
    if state.get("firewall") == "applied":
        if host.firewall_intact(state):
            r.ok("firewall loaded, rules unchanged since install")
        elif host.firewall_loaded():
            r.fail("firewall table present but its rules differ from what was installed")
        else:
            r.fail("firewall table MISSING")
    elif settings.host("firewall"):
        r.warn("firewall requested but %s" % state.get("firewall", "not applied"))
    if state.get("sandbox_relaxed"):
        r.warn("container: sandbox options unavailable here and disabled: %s"
               % ", ".join(state["sandbox_relaxed"]))
    synced = host.time_synced(services)
    if synced is True:
        r.ok("clock synchronised")
    elif synced is False:
        r.warn("clock NOT synchronised (tor may fail to publish/fetch descriptors)")
    for signal in host.relay_signals():
        r.warn("relay on this host: " + signal)
    ssh = host.ssh_ports()
    allowed = {p for p, proto in settings.allow_ports if proto == "tcp"}
    for sock in host.public_listeners():
        if sock["port"] not in ssh and sock["port"] not in allowed and not host.is_tor(sock):
            r.warn("public listener on port %d (%s) shares this server's IP" % (sock["port"], sock["comm"]))
    sshd = host.sshd_effective()
    if sshd.get("passwordauthentication", ["no"])[0] == "yes":
        r.warn("SSH password login is enabled")
    if os.path.exists("/run/reboot-required") or os.path.exists("/var/run/reboot-required"):
        r.warn("a reboot is required to finish installing updates")
    dns = state.get("dns")
    if dns == "encrypted":
        r.ok("name resolution: DNS over TLS only")
    elif dns == "off":
        r.ok("name resolution: off")
    elif dns and dns.startswith("unencrypted"):
        r.warn("name resolution is in cleartext (%s); the hosting network and its resolver "
               "see every name this server looks up" % dns.split(": ", 1)[1])
    elif settings.dns == "plain":
        r.warn("name resolution is in cleartext by choice ([host] dns = plain)")
    old_logs = state.get("old_logs_on_disk")
    if old_logs:
        r.warn("%d MB of pre-install system logs are still on disk; re-run install.sh with "
               "--purge-old-logs, or set [host] old_logs = purge"
               % max(1, old_logs // 1000000))

    if not args.quiet:
        print("%d failed, %d warnings" % (r.failures, r.warnings))
    return 1 if r.failures else 0


def address(args) -> int:
    _require_root()
    addr = tor.onion_address()
    if not addr:
        raise Fatal("no onion address yet (is onionlab installed and tor running?)")
    print("http://%s" % addr)
    return 0


# ======================================================================= watchdog

def _load_watchdog() -> dict:
    try:
        with open(WATCHDOG_STATE_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def check(args) -> int:
    """Health check; with --heal, repair what is safely repairable.

    Only local signals are used (unit state, control socket, loopback HTTP):
    nothing here creates tor circuits or other network traffic.
    """
    _require_root()
    Output.quiet = args.quiet
    state = load_state()
    if not state.get("install_complete"):
        if not state.get("version"):
            return 0                 # never installed, or uninstalled
        # Installed before, but the last install did not finish. Never
        # repair a half-installed system; say so instead of staying silent.
        with exclusive(wait=False) as free:
            if free:                 # (busy = an install is running right now)
                warn("the last install.sh run did not complete; re-run it")
                return 1
        return 0
    services = Services()
    settings = Settings.load(CONFIG_PATH)
    wd = _load_watchdog()
    now = time.time()
    problems = []
    tor_unit, app_unit = _unit(services, UNIT_TOR), _unit(services, UNIT_APP)


    # Every repair runs under the global lock with state re-read inside it,
    # so a repair can never race an install, update or uninstall (and, say,
    # put back a firewall that uninstall just removed). If the lock is busy,
    # this run only reports; the next run (minutes later) repairs.
    held_ctx = exclusive(wait=False) if args.heal else contextlib.nullcontext(True)
    with held_ctx as held:
        if not held:
            problems.append("repairs postponed: another onionlab operation is running")
            args = argparse.Namespace(**dict(vars(args), heal=False))
        state = load_state()
        if not state.get("install_complete"):
            return 0                 # uninstalled or reinstalling meanwhile
        # Firewall: another tool may have flushed or altered the ruleset.
        # Restored with the SSH ports in use NOW (a changed port stays open).
        if state.get("firewall") == "applied" and not host.firewall_intact(state):
            problems.append("firewall rules missing or altered")
            if args.heal and host.nft_binary():
                warn("restoring the firewall rules")
                try:
                    host.apply_firewall(services, host.ssh_ports(), settings.allow_ports, state,
                                       settings.ssh_allow_from)
                except (Fatal, OSError) as exc:
                    warn("could not restore the firewall: %s" % exc)
                if host.firewall_intact(state):
                    problems.pop()
                    save_state(state)
        _check_services(args, services, settings, state, wd, now, problems, tor_unit, app_unit)
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    write_file(WATCHDOG_STATE_PATH, json.dumps(wd) + "\n", 0o600)
    for problem in problems:
        warn(problem)
    return 1 if problems else 0


def _check_services(args, services, settings, state, wd, now, problems, tor_unit, app_unit):
    def restart_tor(reason: str) -> None:
        last = wd.get("last_tor_restart", 0)
        if now - last < TOR_RESTART_COOLDOWN:
            problems.append("%s (tor restarted %d min ago; waiting)" % (reason, (now - last) // 60))
            return
        warn("restarting tor: %s" % reason)
        services.restart(tor_unit)
        wd["last_tor_restart"] = now
        wd.pop("stuck_since", None)

    # tor held back until its go-live time: publish when due, and never
    # treat "not bootstrapped" as a fault before then.
    deferred = tor.publication_deferred()
    if deferred:
        if not services.is_active(tor_unit):
            if args.heal:
                restart_tor("tor was not running")
            if not services.is_active(tor_unit):
                problems.append("tor not running")
        elif publish_due(state, now):
            if args.heal:
                try:
                    go_live(services, state)
                    deferred = False
                except (Fatal, ControlError) as exc:
                    problems.append("could not publish the onion service: %s" % exc)
            else:
                problems.append("onion service is due to be published")

    # tor
    if deferred:
        pass                        # off the network on purpose: nothing to judge
    elif not services.is_active(tor_unit):
        if args.heal:
            restart_tor("tor was not running")
        if not services.is_active(tor_unit):
            problems.append("tor not running")
    else:
        try:
            with TorControl() as ctl:
                running = ctl.version().split("-")[0]
                installed = tor.version_string(tor.tor_version())
                progress, _summary = ctl.bootstrap_progress()
                addr = tor.onion_address()
                healthy = progress == 100 and bool(addr) and ctl.has_descriptor(addr)
            if running and _norm_version(running) != _norm_version(installed):
                problems.append("tor upgraded on disk (%s -> %s)" % (running, installed))
                if args.heal:
                    restart_tor("tor binary was upgraded")
            elif healthy:
                wd.pop("stuck_since", None)
            else:
                stuck = wd.setdefault("stuck_since", now)
                problems.append("tor not ready (bootstrap %d%%, %d min)" % (progress, (now - stuck) // 60))
                if args.heal and now - stuck > STUCK_GRACE \
                        and now - wd.get("last_tor_restart", 0) >= TOR_RESTART_COOLDOWN:
                    if settings.bridges_mode == "auto" and not _refresh_bridges(settings, services,
                                                                                state):
                        problems.append("bridges exhausted: recovery required (copy a freshly "
                                        "built bundle to the server and re-run install.sh)")
                    restart_tor("not ready for %d minutes" % ((now - stuck) // 60))
        except ControlError as exc:
            problems.append("tor control unreachable: %s" % exc)
            if args.heal:
                restart_tor("control socket unreachable")

    # app
    if settings.backend != "builtin":
        return                      # the operator runs (and watches) their own backend
    if not services.is_active(app_unit) or not app_check(settings.proxy_protocol):
        problems.append("web app not answering")
        if args.heal:
            warn("restarting the web app")
            services.restart(app_unit)
            time.sleep(2)
            if app_check(settings.proxy_protocol):
                problems.pop()


def _norm_version(text: str) -> tuple:
    """'0.4.8.13' -> (0, 4, 8, 13); exact comparison, never by prefix."""
    return tuple(int(p) for p in re.findall(r"\d+", text.split("-")[0])[:4])


def _refresh_bridges(settings, services, state) -> bool:
    """Bridges stop working over time (blocked, retired). Replace them from
    the offline bundle's spares, with no network access at all (the
    watchdog has none, and must not contact bridges.torproject.org). False
    if no usable spare is left: then a person has to bring a fresh bundle."""
    from .install import mark_bridges_bad, write_torrc
    bundle = offline.stage(None, Distro())
    if bundle is None or not bundle.bridges:
        return False
    try:
        mark_bridges_bad(state, state.get("bridges", []))
        lines = bridges.select("auto", [], bridges.bad_keys(state), bundle.bridges)
        write_torrc(settings, services, state, tor.tor_binary(), lines)
        state["bridges"] = lines
        save_state(state)
        info("switched to %d spare bridge(s) from the bundle" % len(lines))
        return True
    except (Fatal, OSError) as exc:
        warn("could not switch bridges: %s" % exc)
        return False


# ======================================================================= publishing

def publish_due(state: dict, now: float | None = None) -> bool:
    """True when a held-back service has reached its go-live time."""
    at = state.get("publish_at")
    if not isinstance(at, (int, float)):
        return True             # held back with no time recorded: do not sit on it
    return (now if now is not None else time.time()) >= at


def go_live(services: Services, state: dict) -> str:
    """Let tor onto the network and wait for the descriptor to be published."""
    if not tor.publication_deferred():
        raise Fatal("this service is not being held back; nothing to publish")
    tor.allow_network()
    unit = _unit(services, UNIT_TOR)
    info("letting tor onto the network (first start downloads the consensus)")
    services.restart(unit)
    deadline = time.monotonic() + 900
    address = None
    for _ in range(60):
        address = tor.onion_address()
        if address:
            break
        time.sleep(1)
    if not address:
        raise Fatal("tor has no onion address")
    if not wait_published(address, deadline):
        raise Fatal("tor did not publish %s within 15 minutes" % address)
    state["published"] = True
    state.pop("publish_at", None)
    save_state(state)
    ok("onion service published: %s" % address)
    return address


def publish(args) -> int:
    _require_root()
    state = load_state()
    _require_installed(state)
    if not tor.publication_deferred():
        ok("already published: http://%s" % (tor.onion_address() or "?"))
        return 0
    due = state.get("publish_at")
    if isinstance(due, (int, float)) and time.time() < due and not args.now:
        from .install import _human_delay
        raise Fatal("this service is set to go live %s (%s from now). Run with --now to "
                    "publish it immediately."
                    % (time.strftime("%Y-%m-%d %H:%M %Z", time.localtime(due)),
                       _human_delay(due - time.time())))
    go_live(Services(), state)
    return 0


# ======================================================================= client auth

def _apply_client_change(services: Services) -> None:
    """Reload tor and wait for it to publish a descriptor reflecting the change."""
    addr = tor.onion_address()
    if not addr:
        raise Fatal("no onion address yet")
    unit = _unit(services, UNIT_TOR)

    def reload(_ctl):
        # Through the service manager, so the unit's ExecReload check of the
        # client files runs first (a controller RELOAD would skip it).
        try:
            services.reload(unit)
        except Fatal as exc:
            raise Fatal("tor refused the change (client authorization check failed): %s" % exc)

    with TorControl() as ctl:
        published = ctl.wait_for_upload(addr, time.monotonic() + 600, trigger=reload,
                                        all_dirs=True)
        uploaded, failed = ctl.upload_stats
    if not published:
        raise Fatal("tor did not publish an updated descriptor within 10 minutes")
    ok("updated descriptor accepted by %d of %d onion directories" % (uploaded, uploaded + failed))
    if failed:
        warn("%d directories did not confirm the update; until their copy expires (at most a "
             "few hours) they may still hand out the previous descriptor" % failed)
    info("clients that already fetched the previous descriptor keep it until it expires "
         "(at most a few hours): access changes are not instant in Tor")


def client_auth(args) -> int:
    _require_root()
    state = load_state()
    _require_installed(state)
    services = Services()
    if args.action == "list":
        clients = tor.list_clients()
        if not clients:
            print("client authorization is OFF: anyone with the address can connect")
        for name, key in clients.items():
            print("%-32s %s" % (name, key))
        return 0
    if args.action == "add":
        name = args.name or "client%d" % (len(tor.list_clients()) + 1)
        if name in tor.list_clients():
            raise Fatal("a client named %r exists; remove it first or pick another --name" % name)
        private = None
        if args.key:
            public = tor.normalize_client_key(args.key)
        else:
            public, private = tor.generate_client_keypair()
        first = not tor.list_clients()
        tor.write_client(name, public)
        try:
            tor.verify_clients_loadable(tor.tor_binary())
        except Fatal:
            tor.remove_client(name)
            raise
        previous_mode = tor.access_mode()
        tor.set_access_mode("private")
        try:
            _apply_client_change(services)
        except Fatal:
            # All or nothing: never leave a client authorized whose key was
            # never shown to anyone.
            tor.remove_client(name)
            tor.set_access_mode(previous_mode)
            services.reload(_unit(services, UNIT_TOR))
            raise
        ok("client %r authorized%s" % (name, " — the service is now PRIVATE: only authorized "
                                       "clients can reach it" if first else ""))
        if private:
            addr = tor.onion_address() or "<address>"
            print("\nPrivate key for %r (shown once, not stored on this server):\n" % name)
            print("  Tor Browser key : %s" % private)
            print("  tor daemon file : %s.auth_private containing" % name)
            print("                    %s:descriptor:x25519:%s\n" % (addr[:-6], private))
        return 0
    if args.action == "remove":
        clients = tor.list_clients()
        if args.name not in clients:
            raise Fatal("no client named %r" % args.name)
        if len(clients) == 1 and not args.yes:
            raise Fatal("removing the last client makes the service PUBLIC (reachable by anyone "
                        "with the address). Re-run with --yes to confirm.")
        previous_mode = tor.access_mode()
        tor.remove_client(args.name)
        if len(clients) == 1:
            tor.set_access_mode("public")     # confirmed above with --yes
        try:
            _apply_client_change(services)
        except Fatal:
            # All or nothing: put the client (and the mode) back.
            tor.write_client(args.name, clients[args.name])
            if previous_mode:
                tor.set_access_mode(previous_mode)
            services.reload(_unit(services, UNIT_TOR))
            raise
        ok("client %r removed" % args.name)
        return 0
    raise Fatal("unknown action")


# ======================================================================= identity

def identity_cmd(args) -> int:
    _require_root()
    state = load_state()
    _require_installed(state)
    services = Services()
    if args.action == "export":
        address = identity.export_identity(os.path.abspath(args.path))
        ok("identity of %s exported to %s" % (address, args.path))
        warn("this directory contains the service's SECRET KEY: anyone holding it can "
             "impersonate the service. Store it offline and encrypted.")
        return 0
    new = identity.read_identity(os.path.abspath(args.path))
    current = tor.onion_address()
    if new["address"] == current:
        ok("already using %s" % current)
        return 0
    if not args.yes:
        if not sys.stdin.isatty():
            raise Fatal("refusing to change the onion address non-interactively without --yes")
        answer = input("Replace %s with %s? The old key is backed up. [y/N] "
                       % (current or "(none)", new["address"]))
        if not answer.strip().lower().startswith("y"):
            raise Fatal("aborted")
    tor_unit = _unit(services, UNIT_TOR)
    services.stop(tor_unit)
    backup = identity.backup_current()
    try:
        identity.install_identity(new)
    except (Fatal, OSError):
        if backup:      # a half-written key must never stay: put the old one back
            identity.install_identity(identity.read_identity(backup))
        services.start(tor_unit)
        raise
    services.start(tor_unit)
    deadline = time.monotonic() + 600
    try:
        published = wait_published(new["address"], deadline)
        problem = None if published else "tor did not publish %s within 10 minutes" % new["address"]
    except ControlError as exc:
        problem = "tor did not come back after the identity change: %s" % exc
    if problem:
        # All or nothing: put the previous identity back.
        services.stop(tor_unit)
        if backup:
            identity.install_identity(identity.read_identity(backup))
            services.start(tor_unit)
            raise Fatal(problem + "; the previous identity was restored")
        raise Fatal(problem)
    ok("now serving http://%s" % new["address"])
    if backup:
        info("previous identity backed up to %s (restore with 'onionlab identity import %s')"
             % (backup, backup))
    return 0


# ======================================================================= update

def _update_bridge_sets(settings, state) -> list:
    """The bridge sets to try, in order: unused spares (keeps update traffic
    off the service's entry points), then the service's own."""
    first = _update_bridges(settings, state)
    service = state.get("bridges", []) if settings.bridges_mode == "auto" else []
    sets = [first]
    if service and sorted(service) != sorted(first):
        sets.append(service)
    return sets


def _update_bridges(settings, state) -> list:
    """Bridges for the update client: the configured lines in manual mode;
    in auto mode, spares from the bundle that the service is not using (so
    update traffic does not share the service's entry points), else the
    service's own."""
    mode = settings.bridges_mode
    if mode == "none":
        return []
    if mode == "manual":
        return bridges.select("manual", settings.bridge_lines)
    service = state.get("bridges", [])
    bundle = offline.stage(None, Distro())
    if bundle is not None and bundle.bridges:
        exclude = bridges.bad_keys(state) + [bridges.key(l) for l in service]
        try:
            return bridges.select("auto", [], exclude, bundle.bridges)
        except Fatal:
            pass
    if not service:
        raise Fatal("bridges are configured but none are recorded; run "
                    "'onionlab check --heal' or re-run install.sh")
    return service


def _apply_updates(pk, settings, args) -> None:
    pk.upgrade(["tor", "deb.torproject.org-keyring", "lyrebird", "obfs4proxy", "obfs4"])
    if settings.host("auto_updates") or not args.auto:
        pk.security_upgrade()


def update(args) -> int:
    _require_root()
    Output.quiet = args.quiet
    state = load_state()
    _require_installed(state)
    settings = Settings.load(CONFIG_PATH)
    if args.auto and not settings.host("auto_updates"):
        return 0
    if not state.get("install_complete"):
        # Never update in the middle of (or after a failed) install: the
        # direct updaters may not be off yet, and the bridges not chosen.
        raise Fatal("the installation is not complete; re-run install.sh first")
    direct = [what for what, on in (("[tor] bridges = none", settings.bridges_mode == "none"),
                                    ("[host] updates_via_tor = no",
                                     not settings.host("updates_via_tor"))) if on]
    if direct and not state.get("allow_direct"):
        raise Fatal("%s would make this update connect directly, which was not accepted at "
                    "install; re-run install.sh with --allow-direct to accept it"
                    % " and ".join(direct))
    services = Services()
    distro = Distro()
    pk = Packages(distro, state)
    if distro.family == "pac":
        if args.auto:
            info("Arch Linux: automatic partial upgrades are unsupported; run 'pacman -Syu' regularly")
            return 0
        raise Fatal("Arch Linux supports only full upgrades: run 'pacman -Syu', then "
                    "'onionlab check --heal' restarts tor if it was upgraded")
    before = tor.tor_version()
    if settings.host("updates_via_tor"):
        from .torclient import tor_proxy
        try:
            if distro.family not in ("deb", "rpm") and services.kind != "systemd":
                # Only apt and dnf take an explicit proxy we control; elsewhere
                # only systemd's network confinement could stop a direct fetch.
                raise Fatal("updates through Tor are supported here only with apt or dnf, or "
                            "under systemd; update manually through Tor")
            from . import torclient
            sets = _update_bridge_sets(settings, state)
            for n, lines in enumerate(sets):
                last = n == len(sets) - 1
                try:
                    with tor_proxy(tor.tor_binary(), lines, services.kind == "systemd",
                                   timeout=600 if last else 240) as proxy:
                        pk = Packages(distro, state, proxy=proxy)
                        try:
                            _apply_updates(pk, settings, args)
                        finally:
                            pk.close()
                    break
                except Fatal as exc:
                    # Never start another client while one could not be
                    # stopped: that would lift the guard on its live proxy.
                    if last or torclient._STUCK:
                        raise
                    if isinstance(exc, torclient.BootstrapFailed) and exc.bridge_fault:
                        # Unused spares that do not connect are dropped.
                        bridges.mark_bad(state, lines)
                        save_state(state)
                        warn("spare bridges did not connect (%s); trying the service's bridges"
                             % exc)
                    else:
                        warn("update through the spare bridges failed (%s); trying the "
                             "service's bridges" % exc)
        except Fatal as exc:
            # Never fall back to a direct connection.
            raise Fatal("updates skipped (they only run through Tor): %s" % exc)
    else:
        _apply_updates(pk, settings, args)
    after = tor.tor_version()
    if after != before:
        info("tor upgraded %s -> %s; restarting the instance" % (tor.version_string(before),
                                                              tor.version_string(after)))
        services.restart(_unit(services, UNIT_TOR))
    ok("updates applied (tor %s)" % tor.version_string(after))
    return 0


# ======================================================================= uninstall

def uninstall(args) -> int:
    _require_root()
    state = load_state()
    services = Services()
    if not args.yes:
        if not sys.stdin.isatty():
            raise Fatal("refusing to uninstall non-interactively without --yes")
        what = "everything including the onion identity and accounts database" if args.purge \
            else "onionlab (keeping the onion identity and accounts database)"
        if not input("Remove %s? [y/N] " % what).strip().lower().startswith("y"):
            raise Fatal("aborted")

    # services: stop the periodic jobs first (and any run in progress: an
    # update transaction or watchdog repair must not race the removal).
    if services.kind == "systemd":
        for unit in (TIMER_WATCHDOG, TIMER_UPDATE, UNIT_UPDATE,
                     UNIT_WATCHDOG, torclient.UNIT + ".service",
                     UNIT_APP, UNIT_TOR, UNIT_FIREWALL):
            services.disable(unit, now=True)
        run(["systemctl", "stop", torclient.UNIT + ".service"], check=False)
        for unit in SYSTEMD_UNITS:
            remove_path("/etc/systemd/system/" + unit)
            # Drop-in directories (container compatibility) go with the unit.
            remove_path("/etc/systemd/system/" + unit + ".d")
        services.daemon_reload()
        run(["systemctl", "reset-failed"] + list(SYSTEMD_UNITS), check=False)
    else:
        for name in OPENRC_SERVICES:
            services.disable(name, now=True)
            remove_path("/etc/init.d/" + name)
        for path in OPENRC_PERIODIC:
            remove_path(path)
    from .torclient import unguard
    unguard()
    host.remove_firewall()
    host.unharden_sshd(services)
    # onionlab turned on time synchronisation only if nothing provided it.
    enabled_time = state.get("enabled_time_service")
    if enabled_time:
        unit = enabled_time + ".service" if services.kind == "systemd" else enabled_time
        if services.exists(unit):
            services.disable(unit, now=True)
            info("switched %s back off (onionlab had enabled it)" % enabled_time)
    from . import hardening
    hardening.remove(services, state)
    info("services, firewall and SSH drop-in removed")

    # The distro's own tor service was auto-enabled when onionlab installed the
    # tor package and we switched it off. It stays off (or goes away with
    # --remove-packages): the machine never ran it before onionlab.
    if not args.remove_packages:
        for unit in state.get("disabled_units", []):
            if services.exists(unit):
                info("%s stays disabled (it was only enabled by the tor package install)" % unit)
    # Whatever happens to packages: remove our masks and turn the
    # distribution's own update timers back on (they were on before).
    if services.kind == "systemd":
        for unit in state.get("masked_units", []):
            run(["systemctl", "unmask", unit], check=False)
    # A system tor onionlab stopped at install comes back as it was.
    for entry in state.get("stopped_system_tor", []):
        if services.kind == "systemd":
            run(["systemctl", "unmask", entry["unit"]], check=False)
        if entry.get("enabled"):
            services.enable(entry["unit"])
        if entry.get("active"):
            services.start(entry["unit"])
        info("restored the distribution's own tor (%s)" % entry["unit"])
    # onionlab's Tor repository source goes BEFORE the native update timers
    # come back: a timer that fires at once must not fetch from it directly.
    if state.get("tor_repo"):
        try:
            Packages(Distro(), state).remove_tor_repo()
            state.pop("tor_repo", None)
        except Fatal as exc:
            warn(str(exc))
    if services.kind == "systemd":
        from .install import DIRECT_UPDATERS
        # Older versions kept updaters in the same list as the tor units.
        updaters = list(state.get("disabled_updaters", [])) + [
            u for u in state.get("disabled_units", []) if u in DIRECT_UPDATERS]
        for unit in dict.fromkeys(updaters):
            if services.exists(unit):
                services.enable(unit, now=True)
                info("re-enabled %s" % unit)
    if state.get("enabled_crond"):
        services.disable("crond", now=True)
        info("switched crond back off (onionlab had enabled it)")

    # files
    for path in (LIB_DIR, CLI_PATH, ETC_DIR, TOR_RUN_DIR, LOG_DIR):
        remove_path(path)
    if args.purge:
        for path in (TOR_DATA_DIR, APP_DATA_DIR):
            remove_path(path)
        info("onion identity and accounts database destroyed")
    else:
        for path in (TOR_DATA_DIR, APP_DATA_DIR):
            chown_tree(path, None)   # the service users are about to be deleted
        info("kept %s (onion identity) and %s (accounts); --purge removes them"
             % (TOR_DATA_DIR, APP_DATA_DIR))

    host.selinux_teardown(state)
    remove_path(UPDATE_DIR)
    # Only accounts onionlab recorded creating: without that record, nobody.
    for name in state.get("users_created", []):
        if which("userdel"):
            run(["userdel", name], check=False)       # also drops the user group
            if which("groupdel"):
                run(["groupdel", name], check=False)  # in case USERGROUPS_ENAB is off
        elif which("deluser"):                         # busybox
            run(["deluser", name], check=False)
            run(["delgroup", name], check=False)
    if state.get("web_group_created"):
        run(["groupdel", WEB_GROUP] if which("groupdel") else ["delgroup", WEB_GROUP],
            check=False)

    # packages
    try:
        distro = Distro()
        pk = Packages(distro, state)
        if args.remove_packages and state.get("packages_added"):
            added = list(reversed(state["packages_added"]))
            removed = pk.remove(added)
            if removed:
                info("removed packages onionlab installed: %s" % " ".join(removed))
            kept = [p for p in added if p not in removed and pk.installed(p)]
            if kept:
                warn("kept packages other software now depends on: %s" % " ".join(kept))
    except Fatal as exc:
        warn(str(exc))

    # Keep the record of what onionlab added to the system (so a later
    # 'uninstall --remove-packages' still knows tor etc. came from us), unless
    # it has just been acted on. Identity backups hold secret keys: purge only.
    provenance = {} if args.remove_packages else \
        {k: state[k] for k in ("packages_added", "disabled_units") if state.get(k)}
    if not args.purge and state.get("identity_removed"):
        # The address stays installed, so a reinstall from the same copy
        # (whose key folder was deleted after the first install) keeps it.
        provenance["identity_removed"] = state["identity_removed"]
    if args.purge:
        remove_path(STATE_DIR)
    else:
        for name in os.listdir(STATE_DIR) if os.path.isdir(STATE_DIR) else []:
            # The lock keeps its inode (we hold it; others must queue on it).
            if not name.startswith("identity-backup-") and name != "lock":
                remove_path(os.path.join(STATE_DIR, name))
    if provenance:
        save_state(provenance)
    elif os.path.isdir(STATE_DIR) and set(os.listdir(STATE_DIR)) <= {"lock"}:
        remove_path(STATE_DIR)
    # Verify the end state instead of assuming it.
    left = [p for p in (LIB_DIR, CLI_PATH, ETC_DIR, SSHD_DROPIN_PATH) if os.path.lexists(p)]
    if services.kind == "systemd":
        left += [u for u in SYSTEMD_UNITS if os.path.lexists("/etc/systemd/system/" + u)]
    if host.firewall_loaded():
        left.append("firewall table inet " + SLUG)
    if host.nft_binary() and run([host.nft_binary(), "list", "table", "inet",
                                  torclient.GUARD_TABLE], check=False).returncode == 0:
        left.append("update guard table")
    for name in state.get("users_created", []):
        try:
            pwd.getpwnam(name)
            left.append("user " + name)
        except KeyError:
            pass
    for pid, _user, cmd in host.other_tor_processes():
        if TORRC_PATH in cmd or UPDATE_DIR in cmd:
            left.append("tor process %d" % pid)
    from . import hardening
    left += [p for p in (hardening.SYSCTL_PATH, hardening.COREDUMP_PATH, hardening.JOURNALD_PATH)
             if os.path.lexists(p)]
    if left:
        raise Fatal("uninstall left these behind: %s" % ", ".join(left))
    ok("onionlab uninstalled")
    return 0

