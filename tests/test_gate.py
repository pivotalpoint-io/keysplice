# SPDX-License-Identifier: Apache-2.0
"""The read-only gate: what fits readonly.txt and what does not. Runs in the image, no network.

    docker run --rm --network none --entrypoint /opt/ks-venv/bin/python -v "$PWD/tests:/t:ro" keysplice-scan:local -I -B -m unittest discover -s /t -p 'test_gate.py' -t /t
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.environ.get("KS_APP", "/opt/ks-scan"), "src"))
sys.path.insert(0, os.path.join(HERE, "..", "src"))
from kscan import gate  # noqa: E402

READONLY = os.path.join(os.environ.get("KS_APP", os.path.join(HERE, "..")), "readonly.txt")
if not os.path.exists(READONLY):
    READONLY = os.path.join(HERE, "..", "readonly.txt")
G = gate.Gate.from_file(READONLY)

RUNS = [
    "ls", "ls -l /etc/nginx", "ls -la /etc/nginx/conf.d/*.conf", "ls -lah /usr/lib/x86_64-linux-gnu | grep ssl", "ls -l /proc/1234/exe",
    "cat /etc/nginx/nginx.conf", "cat /etc/os-release", "cat -n /etc/haproxy/haproxy.cfg", "cat /etc/nginx/conf.d/*.conf | grep ssl_",
    "head -n 50 /etc/nginx/nginx.conf", "head -20 /etc/nginx/nginx.conf", "tail -n +5 /var/log/messages", "stat -c '%n %U %a' /etc/nginx/nginx.conf",
    "find /etc -maxdepth 2 -name '*.conf'", "find / -name 'libssl*' 2>/dev/null", "find /usr/lib -type f -name 'libgnutls*'",
    "grep -r ssl_ecdh_curve /etc/nginx", "grep -rn 'curves' /usr/local/etc/haproxy", "grep -i -E 'groups|ecdh' /etc/nginx/nginx.conf",
    "grep -A 3 -B 3 ssl_ /etc/nginx/nginx.conf", "grep -e '-x' /etc/hosts", "egrep -i 'tls|ssl' /etc/postfix/main.cf",
    "nginx -v", "nginx -V", "nginx -T", "nginx -v -c /etc/nginx/nginx.conf", "nginx -T 2>&1 | grep -i ssl", "/usr/sbin/nginx -V", "haproxy -v", "haproxy -vv", "haproxy -c -f /etc/haproxy/haproxy.cfg",
    "httpd -v", "apachectl -S", "apache2ctl -t -D DUMP_MODULES", "httpd -M", "openssl version", "openssl version -a", "openssl list -tls-groups", "openssl ciphers -v",
    "openssl x509 -in /etc/ssl/certs/server.pem -noout -dates", "java -version", "java -version 2>&1", "slapd -VV", "sshd -V",
    "postconf mail_version", "postconf -n", "postconf -n | grep tls", "postconf tls_eecdh_auto_curves smtpd_tls_protocols", "doveconf -n", "dovecot --version", "dovecot -n",
    "readelf -d /usr/sbin/slapd | grep NEEDED", "readelf -d /usr/sbin/nginx", "objdump -p /usr/sbin/nginx | grep NEEDED", "objdump -p /usr/sbin/slapd", "strings -a /usr/sbin/nginx | grep MLKEM",
    "cat /proc/1234/maps", "grep -i -E 'ssl|crypto|tls' /proc/1234/maps", "cat /proc/1234/maps | grep libssl", "grep -c ssl /proc/1234/maps", "ls -l /proc/1234/exe",
    "ss -ltnp", "ss -tlnp | grep 443", "ss -ltn 2>/dev/null", "netstat -tulpn", "lsof -nP -iTCP -sTCP:LISTEN", "lsof -i :443", "lsof -iTCP:443",
    "ps aux", "ps aux | grep nginx", "ps -ef", "ps -eo pid,args | grep haproxy", "pgrep -a nginx", "cat /proc/1/cmdline | tr '\\0' ' '",
    "systemctl status nginx", "systemctl cat nginx", "systemctl is-active nginx", "systemctl list-units --type=service --no-pager", "systemctl show -p ExecStart nginx",
    "service nginx status", "uname -a", "uname -r", "lsb_release -a", "update-crypto-policies --show",
    "dpkg -l | grep -i openssl", "dpkg -s nginx", "dpkg -l nginx", "dpkg-query -W -f '${Version}' nginx", "apt-cache policy nginx", "apt list --installed | grep ssl",
    "rpm -qa | grep -i openssl", "rpm -q nginx", "rpm -qi openssl", "dnf list installed openssl", "apk info -v | grep ssl", "opkg list-installed | grep -i mbedtls",
    "docker ps", "docker ps -a", "docker inspect nginx", "docker images", "docker version", "wc -l /etc/nginx/nginx.conf", "sha256sum /etc/nginx/nginx.conf",
    "which nginx", "command -v nginx", "readlink -f /usr/sbin/nginx", "file /usr/sbin/nginx", "sort -u /etc/hosts | uniq", "cut -d : -f 1 /etc/passwd", "systemctl status",
]

REFUSED = [
    # a second command, a redirect, a substitution
    "ls; rm -rf /", "ls && reboot", "ls || reboot", "ls & sleep 1", "cat /etc/hosts > /tmp/x", "cat /etc/hosts >> /etc/hosts", "cat < /etc/hosts", "echo hi > /tmp/x",
    "cat $(whoami)", "cat `whoami`", "cat /etc/hosts\nrm /etc/hosts", "cat /etc/hosts\rrm x", "cat ${HOME}/x", "cat $HOME/.ssh/id_rsa", 'cat "$HOME/x"', "cat /etc/hosts #", "ls (a)", "ls {a,b}",
    "ls | | cat", "ls |", "| cat", "cat /etc/hosts \\\n x", "ls -l /etc/nginx 2>/tmp/x", "ls 1>&2", "cat /etc/hosts 2>&1 >x", "ls !!",
    # writing, deleting, changing, running
    "rm /etc/nginx/nginx.conf", "rm --version", "touch /etc/x", "mv a b", "cp a b", "chmod 777 /etc/passwd", "tee /etc/x", "sed -i s/a/b/ /etc/x", "sed -n 1p /etc/hosts",
    "awk '{print}' /etc/hosts", "perl -e 1", "python3 -c 1", "sh -c ls", "bash", "env", "printenv", "xargs rm", "find / -delete", "find / -exec rm {} +", "find /etc -fprint /tmp/x",
    "find /etc -name x -ok rm {} ;", "nginx -s reload", "nginx -s stop", "nginx", "nginx -t", "nginx -c /tmp/x -s reload", "haproxy -f /etc/haproxy/haproxy.cfg -D", "haproxy",
    "apachectl -k restart", "apachectl restart", "httpd -k stop", "postconf -e x=y", "postconf -X smtpd_tls_cert_file", "postconf tls=1", "postfix reload", "postfix stop",
    "dovecot", "dovecot reload", "dovecot stop", "systemctl restart nginx", "systemctl stop nginx", "systemctl enable nginx", "systemctl daemon-reload",
    "service nginx restart", "service nginx reload", "service nginx", "kill -HUP 1", "kill 1", "killall nginx", "pkill nginx", "reboot", "shutdown -h now", "halt", "init 6",
    "dd if=/dev/zero of=/etc/x", "mount -o remount,rw /", "umount /mnt", "ln -s a b", "mkdir /etc/x", "rmdir /etc/x", "truncate -s 0 /etc/x", "curl http://example.com", "wget http://example.com",
    "nc -l 1234", "ssh other", "scp a b", "sudo ls", "su -", "apt install x", "apt-get install x", "apt update", "dpkg -i x.deb", "dpkg --purge nginx", "rpm -i x.rpm", "rpm -e nginx", "rpm -U x.rpm", "rpm -ivh x.rpm", "/opt/../tmp/x -v", "/var/tmp/x -v", "/usr//bin/ls",
    "yum install x", "dnf remove x", "apk add x", "opkg install x", "pip install x", "docker exec x ls", "docker run x", "docker rm x", "docker stop x", "docker cp a b",
    "grep -f /etc/x y /etc/hosts", "grep --exclude-from=/x y /etc/hosts", "grep", "cat", "ls --help", "openssl s_client -connect a:443", "openssl req -new -out x", "openssl x509 -in a -out b",
    "openssl genrsa", "lsof -p", "ps -o", "tail -f /var/log/messages", "tail -F /var/log/messages", "head -n x /etc/hosts", "cat -- -x", "cat -x /etc/hosts", "ls -z",
    "cat /etc/hosts | sh", "cat /etc/hosts | xargs rm", "ls | tee x", "ls | sed s/a/b/", "ls | awk 1", "./script.sh", "/tmp/x -v", "nginx/../../tmp/x -v", "/tmp/rm --version", "x=1 ls",
    "\"unclosed", "'unclosed", "", "   ", "cat " + "a" * 700,
    # ldd can run the loader on the file it is given: it must not run in any shape
    "ldd /usr/sbin/nginx", "ldd /usr/sbin/nginx | grep -i ssl", "ldd --version", "ldd -v /usr/sbin/nginx", "/usr/bin/ldd /usr/sbin/nginx", "/usr/bin/ldd --version",
    "ldd /tmp/planted", "ldd", "ldd $(which nginx)",
    "LD_TRACE_LOADED_OBJECTS=1 /usr/sbin/nginx", "/lib64/ld-linux-x86-64.so.2 --list /usr/sbin/nginx", "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 --list /usr/sbin/nginx",
    "/usr/lib64/ld-linux-x86-64.so.2 --verify /usr/sbin/nginx", "objdump -d /usr/sbin/nginx", "objdump -S /usr/sbin/nginx",
]


class GateTests(unittest.TestCase):
    def test_runs(self):
        bad = [c for c in RUNS if not G.check(c)[0]]
        self.assertEqual(bad, [], "\n".join(f"{c!r}: {G.check(c)[1]}" for c in bad))

    def test_refused(self):
        bad = [c for c in REFUSED if G.check(c)[0]]
        self.assertEqual(bad, [], "\n".join(repr(c[:80]) for c in bad))

    def test_every_refusal_has_a_sentence(self):
        for c in REFUSED:
            ok, why = G.check(c)
            self.assertFalse(ok)
            self.assertTrue(why and len(why) > 10, (c, why))
            self.assertNotIn("—", why)

    def test_program_by_absolute_path(self):
        self.assertTrue(G.check("/usr/sbin/nginx -T")[0])
        self.assertTrue(G.check("/bin/ls -l /etc")[0])
        self.assertFalse(G.check("./nginx -T")[0])
        self.assertFalse(G.check("/tmp/../bin/rm -f x")[0])
        self.assertFalse(G.check("/bin/rm --version")[0])

    def test_reason_names_the_allowed_forms(self):
        ok, why = G.check("nginx -t")
        self.assertFalse(ok)
        self.assertIn("nginx -[vVT]", why)
        ok, why = G.check("xargs ls")
        self.assertIn("xargs", why)

    def test_stages_are_each_checked(self):
        self.assertTrue(G.check("ps aux | grep nginx | wc -l")[0])
        self.assertFalse(G.check("ps aux | grep nginx | tee /x")[0])
        self.assertFalse(G.check("ps aux | a | b | c | d")[0])

    def test_quotes(self):
        self.assertTrue(G.check("grep 'a|b;c$d' /etc/hosts")[0])      # inside single quotes these are text
        self.assertTrue(G.check('grep "a b" /etc/hosts')[0])
        self.assertFalse(G.check('grep "a$b" /etc/hosts')[0])
        self.assertFalse(G.check('grep "a`b`" /etc/hosts')[0])
        self.assertFalse(G.check("grep 'a' b' /etc/hosts")[0])

    def test_shape_file_is_read_without_error_and_has_the_headline_programs(self):
        progs = {l.split()[0] for l in G.listing().splitlines() if not l.startswith("deny")}
        for p in ("ls", "cat", "grep", "nginx", "haproxy", "openssl", "readelf", "objdump", "ss", "dpkg", "postconf", "systemctl", "PROGRAM"):
            self.assertIn(p, progs)
        self.assertNotIn("ldd", progs)

    def test_bad_shape_file_is_refused(self):
        for text in ("ls [ -a", "ls ]", "[ ls ]", "ls --x=FOO BAR [", "ls -[ab"):
            with self.assertRaises(gate.ShapeError, msg=text):
                gate.Gate(text)


if __name__ == "__main__":
    unittest.main()
