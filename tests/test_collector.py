import base64
import hashlib

from fleetaudit import collector as c


def test_sshd_t():
    out = c.parse_sshd_t("port 22\nPermitRootLogin no\nciphers aes256-gcm@openssh.com,aes128-ctr\nhostkey /etc/ssh/a\nhostkey /etc/ssh/b\n")
    assert out["permitrootlogin"] == "no" and out["ciphers"] == "aes256-gcm@openssh.com,aes128-ctr"
    assert out["hostkey"] == "/etc/ssh/a /etc/ssh/b"


def test_os_release_family():
    assert c.parse_os_release('ID=ubuntu\nID_LIKE=debian\nVERSION_ID="22.04"\n')["family"] == "debian"
    assert c.parse_os_release('ID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="9.4"\n')["family"] == "rhel"


def test_shadow_never_keeps_hashes():
    out = c.parse_shadow("root:!:20000:0:99999:7:::\nana:$6$salt$hash:20300:1:365:7:30::\nbad::20000:0:99999:7:::\n")
    assert out == {
        "root": {"password": "locked", "last_change_days": 20000, "max_days": 99999, "inactive_days": None},
        "ana": {"password": "set", "last_change_days": 20300, "max_days": 365, "inactive_days": 30},
        "bad": {"password": "empty", "last_change_days": 20000, "max_days": 99999, "inactive_days": None},
    }
    assert "$6$" not in str(out)


def test_lastlog():
    text = (
        "Username         Port     From             Latest\n"
        "root                                       **Never logged in**\n"
        "ana.ruiz         pts/0    10.40.1.12       Mon Dec 14 09:12:44 +0000 2026\n"
    )
    out = c.parse_lastlog(text)
    assert out == {"root": None, "ana.ruiz": "2026-12-14T09:12:44+00:00"}


def test_fingerprint_matches_openssh_format():
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(32))
    line = f'from="10.0.0.0/8" ssh-ed25519 {base64.b64encode(blob).decode()} ana@laptop'
    fp = c.key_fingerprint(line)
    assert fp["fingerprint"] == "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    assert fp["type"] == "ssh-ed25519" and fp["comment"] == "ana@laptop"
    assert c.key_fingerprint("# a comment") is None


def test_apt_simulate_marks_security_origin():
    text = (
        "Inst openssl [3.0.2-0ubuntu1.17] (3.0.2-0ubuntu1.18 Ubuntu:22.04/jammy-security [amd64])\n"
        "Inst vim [2:8.2.3995-1ubuntu2.20] (2:8.2.3995-1ubuntu2.21 Ubuntu:22.04/jammy-updates [amd64])\n"
        "Conf openssl (3.0.2-0ubuntu1.18 Ubuntu:22.04/jammy-security [amd64])\n"
    )
    out = c.parse_apt_simulate(text)
    assert [(u["package"], u["security"]) for u in out] == [("openssl", True), ("vim", False)]


def test_dnf_updateinfo():
    out = c.parse_dnf_updateinfo(
        "RLSA-2024:9333 Important/Sec. openssl-libs-1:3.0.7-28.el9_4.x86_64\nRLSA-2024:9001 Moderate/Sec.  curl-7.76.1-29.el9_4.1.x86_64\n"
    )
    assert out[0]["package"] == "openssl-libs" and out[0]["severity"] == "important" and out[0]["advisory"] == "RLSA-2024:9333"
    assert out[1]["package"] == "curl" and out[1]["severity"] == "moderate"


def test_sudoers_keeps_includes_drops_comments():
    assert c.parse_sudoers("# comment\nDefaults use_pty\n\n#includedir /etc/sudoers.d\n%sre ALL=(ALL) ALL\n") == [
        "Defaults use_pty",
        "#includedir /etc/sudoers.d",
        "%sre ALL=(ALL) ALL",
    ]


def test_group():
    assert c.parse_group("sre:x:2000:ana.ruiz,ben.osei\nempty:x:2001:\n") == {"sre": ["ana.ruiz", "ben.osei"], "empty": []}
