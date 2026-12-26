"""install.sh: what it opens, what it leaves behind. The parts that touch the system run in a mount and network
namespace of their own, with empty folders over /run, /var/lib and the /etc folders the installer writes to."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TEXT = (ROOT / "install.sh").read_text()
needs_ns = pytest.mark.skipif(os.geteuid() != 0 or not shutil.which("nft"), reason="needs root and nft")


def part(start: str, end: str) -> str:
    return TEXT[TEXT.index(start):TEXT.index(end, TEXT.index(start))]


def boxed(script: str, **env) -> subprocess.CompletedProcess:
    head = ("set -eu; for d in /run /var/lib /etc/sysctl.d /etc/modules-load.d /etc/iproute2; do [ -d $d ] || continue; mount -t tmpfs none $d; done; "
            "[ ! -d /run/systemd/system ]; ip link set lo up\n")  # no systemd in here: units of this machine are not touched
    return subprocess.run(["unshare", "-mn", "--propagation", "private", "bash", "-c", head + script],
                          env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", **{k: str(v) for k, v in env.items()}},
                          capture_output=True, text=True, timeout=60)


def test_shipped_list_is_what_the_repository_holds():
    names = " ".join(part('SHIPPED="', '# ------').split('"')[1].split()).split()
    if not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    r = subprocess.run(["git", "-c", f"safe.directory={ROOT}", "ls-tree", "--name-only", "HEAD"], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert sorted(names) == sorted(r.stdout.split())  # all of it: tests/security/integrity.sh compares an installation with the release


def test_files_left_in_the_folder_stay_private(tmp_path):
    src, dst = tmp_path / "src", tmp_path / "opt"
    for d in (src / "backend", src / "data", dst):
        d.mkdir(parents=True)
    for f in ("run.sh", "install.sh", "backend/a.py", "fac-backup.tgz", "data/users.json", "wg0.key"):
        (src / f).write_text("x")
    (src / "memory/private").mkdir(parents=True)  # the owner's private notes (CLAUDE.md), never in Git
    (src / "memory/private/notes.md").write_text("x")
    (dst / "old-backup.tgz").write_text("x")  # copied by an earlier version, readable for everyone
    (dst / "old-backup.tgz").chmod(0o644)
    (dst / "elsewhere").symlink_to(src / "data")
    before = (src / "data").stat().st_mode
    subprocess.run(["bash", "-euc", "umask 022; say() { :; }; chown() { :; }\n" + part('SHIPPED="', "# ------")
                    + part('say "Copying FAC', 'say "Creating Python')], check=True,
                   env={"PATH": os.environ["PATH"], "SRC": str(src), "PREFIX": str(dst)})
    assert sorted(p.name for p in dst.iterdir()) == ["backend", "elsewhere", "install.sh", "memory", "old-backup.tgz", "run.sh"]
    assert not (dst / "memory/private").exists()
    assert (dst / "old-backup.tgz").stat().st_mode & 0o077 == 0
    assert (dst / "backend/a.py").stat().st_mode & 0o777 == 0o644
    assert (src / "data").stat().st_mode == before  # links are not followed


def test_virtual_environment_ignores_the_current_folder(tmp_path):
    (tmp_path / "venv.py").write_text("open('planted', 'w')\n")
    line = next(x for x in TEXT.splitlines() if "-m venv" in x)
    subprocess.run(["bash", "-euc", line], cwd=tmp_path, env={"PATH": os.environ["PATH"], "PREFIX": str(tmp_path / "opt")},
                   capture_output=True, timeout=60)
    assert not (tmp_path / "planted").exists()


def test_service_reads_the_settings_of_this_installation():
    unit = (ROOT / "deploy/fac.service").read_text()
    assert "\nEnvironmentFile=/etc/fac/fac.env\n" in unit  # without "-": no settings, no start
    sed = part("  sed -i -e \"s#/opt/fac#$PREFIX#g\" -e \"s#/etc/fac/", "  install -m 0644 \"$PREFIX/deploy/fac-lockdown")
    out = subprocess.run(["bash", "-c", sed.replace("sed -i", "sed").replace("/etc/systemd/system/fac.service", str(ROOT / "deploy/fac.service"))],
                         env={"PATH": os.environ["PATH"], "PREFIX": "/srv/fac", "ETC": "/srv/etc"}, capture_output=True, text=True).stdout
    assert "EnvironmentFile=/srv/etc/fac.env" in out and "/opt/fac" not in out


@needs_ns
@pytest.mark.parametrize("confirmed", [False, True])
def test_upgrade_does_not_leave_a_router_without_rules(tmp_path, confirmed):
    """v0.4.4 and older switched forwarding on at boot, with or without a ruleset."""
    data = tmp_path / "data"
    data.mkdir()
    if confirmed:
        (data / "running.json").write_text("{}")
    r = boxed("say() { echo \"$@\"; }; modprobe() { :; }; SYSCTL_FILE=/etc/sysctl.d/90-fac.conf MOD_CORE=/run/a MOD_NET=/run/b RT_PROTOS=/run/c/d\n"
              "printf 'net.ipv4.ip_forward = 1\\nnet.ipv6.conf.all.forwarding = 1\\n' > $SYSCTL_FILE; sysctl -q -e -p $SYSCTL_FILE\n"
              + part('say "Kernel settings', "# ---------------------------------------------------------------------------- data, TLS")
              + "\ncat /proc/sys/net/ipv4/ip_forward; grep -c ip_forward' = ' $SYSCTL_FILE || true", PREFIX=ROOT, DATA=data)
    assert r.returncode == 0, r.stderr
    assert r.stdout.splitlines()[-2:] == ["1" if confirmed else "0", "0"]
    assert (data / "forwarding.before").exists() == confirmed
    if confirmed:
        assert "net.ipv4.ip_forward = 0" in (data / "forwarding.before").read_text()


@needs_ns
def test_uninstall_ends_vpn_and_forwarding_of_a_moved_installation(tmp_path):
    data, etc, prefix = tmp_path / "var/data", tmp_path / "etc/fac", tmp_path / "opt/fac"
    for d in (data / "vpn/host", etc, prefix):
        d.mkdir(parents=True)
    (etc / "fac.env").write_text(f"FAC_DATA_DIR={data}\n")
    (data / "vpn/host/interfaces").write_text("wg7\n")
    (data / "vpn/host/wg0.key").write_text("x")
    (data / "forwarding.before").write_text("net.ipv4.ip_forward = 0\nnet.no.such.switch = 0\n")
    (data / "users.json").write_text("{}")
    r = boxed("ip link add wg7 type veth peer name p7; ip link add wg0 type veth peer name p0; ip link add wg9 type veth peer name p9\n"
              "sysctl -qw net.ipv4.ip_forward=1; nft add table inet fac\n"
              f"bash {ROOT}/install.sh --uninstall >/dev/null\n"
              "ip -br link | grep -o '^wg[0-9]'; cat /proc/sys/net/ipv4/ip_forward; nft list tables | wc -l",
              FAC_PREFIX=prefix, FAC_ETC=etc)
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == ["wg9", "0", "0"]  # wg9 is not FAC's
    assert not prefix.exists() and (data / "users.json").exists()  # without --purge the data stays


@pytest.mark.parametrize("folder,ok", [("/", False), ("/var", False), ("var/lib/fac", False), ("/srv/../fac", False), ("/srv/fac", True)])
def test_installer_refuses_folders_it_could_wipe(tmp_path, folder, ok):
    """Only the check itself is run, never the installer: a broken check must not delete anything here."""
    check = part('PREFIX="${FAC_PREFIX', "WITH_SURICATA=0")
    assert "rm " not in check
    r = subprocess.run(["bash", "-euc", check + "echo accepted"], capture_output=True, text=True,
                       env={"PATH": "/usr/bin:/bin", "FAC_DATA": folder, "FAC_PREFIX": str(tmp_path / "a/b"), "FAC_ETC": str(tmp_path / "a/c")})
    assert (r.returncode, r.stdout) == ((0, "accepted\n") if ok else (2, "")) and ("not a folder of its own" in r.stderr) != ok
