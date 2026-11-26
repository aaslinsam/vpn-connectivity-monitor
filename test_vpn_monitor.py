import os
import socket
import tempfile
import threading
import unittest

import vpn_monitor as vm


def fake_fs(root, operstate=None, openvpn=True):
    sys_net, proc = os.path.join(root, "net"), os.path.join(root, "proc")
    os.makedirs(os.path.join(proc, "42"))
    with open(os.path.join(proc, "42", "comm"), "w") as f:
        f.write("openvpn\n" if openvpn else "bash\n")
    os.makedirs(os.path.join(sys_net, "tun0"))
    if operstate:
        with open(os.path.join(sys_net, "tun0", "operstate"), "w") as f:
            f.write(operstate + "\n")
    return sys_net, proc


class Checks(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen()
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        try:
            self.srv.accept()
        except OSError:  # socket closed in tearDown before anyone connected
            pass

    def tearDown(self):
        self.srv.close()
        self.tmp.cleanup()

    def args(self, sys_net, proc, port=None):
        return vm.parse(["--sys-net", sys_net, "--proc", proc, "--host", "127.0.0.1", "--port", str(port or self.port),
                         "--dns-name", "localhost", "--once"])

    def test_all_up(self):
        r = vm.check(self.args(*fake_fs(self.tmp.name, "unknown")))
        self.assertEqual(r, {"process": True, "tunnel": True, "dns": True, "reach": True})
        self.assertIsNone(vm.first_failure(r))

    def test_no_openvpn_stops_early(self):
        r = vm.check(self.args(*fake_fs(self.tmp.name, "up", openvpn=False)))
        self.assertEqual(r, {"process": False})
        self.assertEqual(vm.first_failure(r), "process")

    def test_tunnel_down_or_missing(self):
        sys_net, proc = fake_fs(self.tmp.name, "down")
        self.assertEqual(vm.first_failure(vm.check(self.args(sys_net, proc))), "tunnel")
        self.assertFalse(vm.tunnel_up("tun9", sys_net))

    def test_unreachable_target(self):
        closed = socket.socket(); closed.bind(("127.0.0.1", 0)); port = closed.getsockname()[1]; closed.close()
        r = vm.check(self.args(*fake_fs(self.tmp.name, "up"), port=port))
        self.assertEqual(vm.first_failure(r), "reach")

    def test_once_exit_codes(self):
        sys_net, proc = fake_fs(self.tmp.name, "up")
        base = ["--sys-net", sys_net, "--proc", proc, "--host", "127.0.0.1", "--port", str(self.port),
                "--dns-name", "localhost", "--once"]
        self.assertEqual(vm.main(base), 0)
        no_openvpn = base[:2] + ["--proc", sys_net] + base[4:]  # a dir with no pid folders
        self.assertEqual(vm.main(no_openvpn), 1)


if __name__ == "__main__":
    unittest.main()
