"""onionlab.ini handling for the admin side ([tor], [host], and the bits of
[app] the admin needs). The app reads the same file for [app]/[captcha]/[auth]."""

from __future__ import annotations

import configparser
import io
import re
import tempfile
import os

import re

from .common import APP_SOCKET, Fatal

DEFAULTS = {
    "app": {"port": "8085", "proxy_protocol": "yes"},
    "tor": {"pow": "auto", "max_streams": "32", "bridges": "auto", "bridge_lines": "",
            "identity": "", "publish_delay": "no"},
    "host": {"firewall": "yes", "allow_ports": "", "ssh_allow_from": "",
             "auto_updates": "yes", "updates_via_tor": "yes", "kernel_hardening": "yes",
             "volatile_logs": "yes", "time_sync": "yes", "tor_repo": "yes",
             "allow_relay_host": "no", "ssh_onion": "no",
             "old_logs": "purge", "dns": "encrypted",
             "dns_servers": "9.9.9.9#dns.quad9.net 1.1.1.1#cloudflare-dns.com"},
}


_DURATION_RE = re.compile(r"^(\d+)\s*([smhd])$")
_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def _duration(text: str, where: str) -> int:
    match = _DURATION_RE.match(text.strip())
    if not match:
        raise Fatal("%s: %r is not a duration like 30m, 6h or 2d" % (where, text))
    return int(match.group(1)) * _UNIT_SECONDS[match.group(2)]


class Settings:
    def __init__(self, parser: configparser.ConfigParser):
        self.parser = parser
        self.changed: list = []   # (section, key, value) set by command-line flags

    @classmethod
    def load(cls, path: str | None) -> "Settings":
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_dict(DEFAULTS)
        if path:
            try:
                with open(path, encoding="utf-8") as fh:
                    parser.read_file(fh)
            except FileNotFoundError:
                raise Fatal("configuration file not found: %s" % path)
            except configparser.Error as exc:
                raise Fatal("invalid configuration %s: %s" % (path, exc))
        settings = cls(parser)
        settings.validate()
        return settings

    def _bool(self, section: str, key: str) -> bool:
        try:
            return self.parser.getboolean(section, key)
        except ValueError:
            raise Fatal("[%s] %s must be yes or no" % (section, key))

    def _int(self, section: str, key: str, low: int, high: int) -> int:
        try:
            value = self.parser.getint(section, key)
        except ValueError:
            raise Fatal("[%s] %s must be a number" % (section, key))
        if not low <= value <= high:
            raise Fatal("[%s] %s must be between %d and %d" % (section, key, low, high))
        return value

    def validate(self) -> None:
        from .host import parse_port_spec
        self.app_port
        self.max_streams
        for key in ("firewall", "auto_updates", "updates_via_tor", "kernel_hardening",
                    "volatile_logs", "time_sync", "tor_repo",
                    "allow_relay_host", "ssh_onion"):
            self._bool("host", key)
        self._bool("app", "proxy_protocol")
        self.purge_old_logs
        self.dns
        self.dns_servers
        self.backend_target
        if self.parser.has_option("host", "ssh_hardening") and \
                self.parser.get("host", "ssh_hardening").strip().lower() != "yes":
            raise Fatal("[host] ssh_hardening is no longer a choice: onionlab always enforces "
                        "key-only SSH logins. Remove that line from onionlab.ini.")
        # A misspelt setting must not silently fall back to a default (it
        # could quietly turn a protection off).
        extra = sorted(set(self.parser.sections()) - {"app", "captcha", "auth", "tor", "host", "install"})
        if extra:
            raise Fatal("unknown section(s) in the configuration: %s"
                        % ", ".join("[%s]" % s for s in extra))
        for section in ("tor", "host"):
            known = set(DEFAULTS[section]) | ({"ssh_hardening"} if section == "host" else set())
            unknown = sorted(set(self.parser.options(section)) - known)
            if unknown:
                raise Fatal("unknown setting(s) in [%s]: %s" % (section, ", ".join(unknown)))
        if self.parser.get("tor", "pow").lower() not in ("auto", "yes", "no"):
            raise Fatal("[tor] pow must be auto, yes or no")
        self.publish_delay
        if self.bridges_mode not in ("none", "auto", "manual"):
            raise Fatal("[tor] bridges must be none, auto or manual")
        if self.bridges_mode == "manual":
            from .bridges import parse_line
            if not self.bridge_lines:
                raise Fatal("[tor] bridges = manual needs [tor] bridge_lines")
            for line in self.bridge_lines:
                if parse_line(line) is None:
                    # Name only the transport: the rest of a line (address,
                    # cert, URL) is a secret and would end up in logs.
                    kind = (line.split() or ["?"])[0][:20]
                    raise Fatal("[tor] bridge line #%d (%s) is not a valid obfs4/webtunnel line"
                                % (self.bridge_lines.index(line) + 1, kind))
        for spec in self.allow_ports_raw:
            parse_port_spec(spec)
        self.ssh_allow_from

    # ------------------------------------------------------------ accessors
    @property
    def app_port(self) -> int:
        return self._int("app", "port", 1024, 65535)

    @property
    def backend(self) -> str:
        """What tor forwards the onion's port 80 to: "builtin" (onionlab's own
        web app) or the operator's own server."""
        return self.parser.get("app", "backend", fallback="builtin").strip() or "builtin"

    @property
    def backend_target(self) -> str:
        """The torrc HiddenServicePort target, validated."""
        value = self.backend
        if value == "builtin":
            return "unix:" + APP_SOCKET
        if value.startswith("unix:"):
            path = value[len("unix:"):]
            if not path.startswith("/") or ".." in path.split("/"):
                raise Fatal("[app] backend: %r is not an absolute socket path" % path)
            return value
        if re.match(r"^(127\.0\.0\.1|\[::1\]):([0-9]{1,5})$", value):
            port = int(value.rsplit(":", 1)[1])
            if not 1 <= port <= 65535:
                raise Fatal("[app] backend: port out of range in %r" % value)
            return value
        raise Fatal("[app] backend must be 'builtin', 'unix:/absolute/path.sock', or a "
                    "loopback address like 127.0.0.1:8080 (got %r). A backend on any other "
                    "address would be reachable off this machine." % value)

    @property
    def proxy_protocol(self) -> bool:
        return self._bool("app", "proxy_protocol")

    @property
    def max_streams(self) -> int:
        return self._int("tor", "max_streams", 1, 65535)

    @property
    def pow_mode(self) -> str:
        return self.parser.get("tor", "pow").lower()

    @property
    def publish_delay(self) -> tuple | None:
        """How long after the install the onion service is published:
        ``(low, high)`` seconds to pick from, or None to publish at once.

        Until it is published this server makes no Tor connection at all, so
        the moment someone logged in to set the service up cannot be matched
        with the moment the service appeared."""
        raw = self.parser.get("tor", "publish_delay", fallback="no").strip().lower()
        if raw in ("", "no", "off", "none", "0"):
            return None
        rest = raw[len("random"):].strip() if raw.startswith("random") else raw
        if not rest:
            rest = "1h-24h"                       # bare "random"
        parts = [p for p in rest.replace("-", " ").replace(",", " ").split() if p]
        if len(parts) not in (1, 2):
            raise Fatal("[tor] publish_delay must be 'no', a delay like '6h', or a range "
                        "like 'random 1h-24h' (got %r)" % raw)
        bounds = [_duration(part, "[tor] publish_delay") for part in parts]
        low, high = (bounds * 2)[:2]
        if low > high:
            raise Fatal("[tor] publish_delay: the range starts after it ends (%r)" % raw)
        if high > 30 * 86400:
            raise Fatal("[tor] publish_delay: at most 30d (got %r)" % raw)
        if low < 60:
            raise Fatal("[tor] publish_delay: at least 60s, or 'no' to publish at once "
                        "(got %r)" % raw)
        return (low, high)

    @property
    def bridges_mode(self) -> str:
        return self.parser.get("tor", "bridges").strip().lower()

    @property
    def bridge_lines(self) -> list:
        return [l.strip() for l in self.parser.get("tor", "bridge_lines").splitlines() if l.strip()]

    @property
    def allow_ports_raw(self) -> list:
        raw = self.parser.get("host", "allow_ports")
        return [p for p in raw.replace(",", " ").split() if p]

    @property
    def allow_ports(self) -> list:
        from .host import parse_port_spec
        return [parse_port_spec(p) for p in self.allow_ports_raw]

    @property
    def ssh_allow_from(self) -> list:
        """Networks allowed to open new SSH connections (empty: any)."""
        import ipaddress
        nets = []
        for item in self.parser.get("host", "ssh_allow_from").replace(",", " ").split():
            try:
                nets.append(ipaddress.ip_network(item, strict=False))
            except ValueError:
                raise Fatal("[host] ssh_allow_from: %r is not an IP address or network" % item)
        return nets

    @property
    def purge_old_logs(self) -> bool:
        """[host] old_logs: delete the on-disk journal that Storage=volatile
        has just made obsolete (purge, the default), or leave it (keep).
        Those files hold the history from before onionlab existed on this
        machine, the installing login included."""
        value = self.parser.get("host", "old_logs").strip().lower()
        if value not in ("purge", "keep"):
            raise Fatal("[host] old_logs must be purge or keep")
        return value == "purge"

    @property
    def dns(self) -> str:
        """[host] dns: how this machine resolves names.
        encrypted (default) - DNS over TLS to [host] dns_servers, so the
                              hosting network sees no query contents;
        plain               - whatever the image/DHCP configured (visible
                              to the provider and to its resolver);
        off                 - no name resolution at all. Only sensible with
                              an offline bundle: updates go over Tor, which
                              resolves at the exit, but the clock daemon and
                              any backend of your own lose name lookups."""
        value = self.parser.get("host", "dns").strip().lower()
        if value not in ("encrypted", "plain", "off"):
            raise Fatal("[host] dns must be encrypted, plain or off")
        return value

    @property
    def dns_servers(self) -> list:
        """Resolvers for [host] dns = encrypted, as systemd-resolved wants
        them: ADDRESS#HOSTNAME, the hostname being the name in the server's
        certificate (without it there is nothing to verify)."""
        import ipaddress
        servers = []
        for item in self.parser.get("host", "dns_servers").replace(",", " ").split():
            address, _, name = item.partition("#")
            try:
                ipaddress.ip_address(address)
            except ValueError:
                raise Fatal("[host] dns_servers: %r is not an IP address" % address)
            if not name:
                raise Fatal("[host] dns_servers: %s needs #HOSTNAME, the name in its "
                            "certificate (e.g. 9.9.9.9#dns.quad9.net)" % address)
            servers.append("%s#%s" % (address, name))
        if not servers and self.dns == "encrypted":
            raise Fatal("[host] dns = encrypted needs at least one entry in dns_servers")
        return servers

    def host(self, key: str) -> bool:
        return self._bool("host", key)

    def set(self, section: str, key: str, value: str) -> None:
        if not self.parser.has_section(section):
            self.parser.add_section(section)
        self.parser.set(section, key, value)
        self.changed.append((section, key, value))

    def persist(self, path: str) -> None:
        """Write values changed by command-line flags back into ``path``
        (line-based, so its comments survive), so the next install.sh run
        keeps them instead of silently reverting to the file."""
        if not self.changed or not os.path.isfile(path):
            return
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().split("\n")
        for section, key, value in self.changed:
            current, done, insert_at = None, False, None
            for idx, line in enumerate(lines):
                stripped = line.strip()
                if stripped.startswith("[") and stripped.endswith("]"):
                    if current == section and insert_at is None:
                        insert_at = idx
                    current = stripped[1:-1]
                elif current == section and re.match(r"%s\s*=" % re.escape(key), stripped):
                    lines[idx] = "%s = %s" % (key, value)
                    done = True
                    break
            if not done:
                if current == section and insert_at is None:
                    insert_at = len(lines)
                if insert_at is None:
                    lines += ["", "[%s]" % section]
                    insert_at = len(lines)
                lines.insert(insert_at, "%s = %s" % (key, value))
        fd, tmp = tempfile.mkstemp(prefix=".config.ini.", dir=os.path.dirname(path))
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines))
        os.chmod(tmp, os.stat(path).st_mode & 0o777)
        os.replace(tmp, path)

    def dump_app(self) -> str:
        """Only what the web app needs ([app], [captcha], [auth] and plugin
        sections): no bridge lines, no host settings."""
        app = configparser.ConfigParser(interpolation=None)
        for section in self.parser.sections():
            if section not in ("tor", "host"):
                app[section] = dict(self.parser.items(section, raw=True))
        buf = io.StringIO()
        buf.write("# Generated automatically: the web app's settings only.\n\n")
        app.write(buf)
        return buf.getvalue()

    def dump(self) -> str:
        buf = io.StringIO()
        buf.write("# Installed automatically. Edit your copy in the repository's config/\n"
                  "# directory (or run wizard.py) and re-run install.sh to change it.\n\n")
        self.parser.write(buf)
        return buf.getvalue()
