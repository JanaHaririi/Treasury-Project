"""Task 1.3 tests: the signed handshake succeeds, and every bad handshake is refused."""
import queue
import threading
import unittest

from treasury.certificates import create_certificate
from treasury.handshake import HandshakeError, member_handshake, server_handshake
from treasury.keys import generate_keypair, public_key_pem


def pipe():
    """Two connected (send, recv) pairs, like the two ends of a TCP connection."""
    a_to_b, b_to_a = queue.Queue(), queue.Queue()

    def recv_from(q):
        return lambda: q.get(timeout=5)
    return (a_to_b.put, recv_from(b_to_a)), (b_to_a.put, recv_from(a_to_b))


class HandshakeTests(unittest.TestCase):
    def setUp(self):
        self.founder = generate_keypair()
        self.founder_pub = self.founder.public_key()
        self.server_key = generate_keypair()
        self.m1_key = generate_keypair()
        self.server_cert = self.cert("server", self.server_key)
        self.m1_cert = self.cert("M1", self.m1_key)

    def cert(self, name, key, signer=None, group=None):
        kwargs = {"group": group} if group else {}
        return create_certificate(signer or self.founder, name, public_key_pem(key), **kwargs).to_dict()

    def run_both(self, m_cert=None, m_key=None, s_cert=None, s_key=None, signed=True):
        member_end, server_end = pipe()
        results = {}

        def server():
            try:
                results["server"] = server_handshake(*server_end, s_key or self.server_key,
                                                     s_cert or self.server_cert, self.founder_pub,
                                                     signed=signed)
            except HandshakeError as e:
                results["server"] = e
                server_end[0](None)  # "close" the connection

        t = threading.Thread(target=server)
        t.start()
        try:
            results["member"] = member_handshake(*member_end, "M1", m_key or self.m1_key,
                                                 m_cert or self.m1_cert, self.founder_pub, signed=signed)
        except HandshakeError as e:
            results["member"] = e
            member_end[0](None)
        t.join(5)
        return results

    def test_good_handshake(self):
        r = self.run_both()
        m, s = r["member"], r["server"]
        self.assertEqual(s.member_name, "M1")
        self.assertEqual((m.X_hex, m.Y_hex), (s.X_hex, s.Y_hex))
        self.assertEqual(m.shared_secret(), s.shared_secret())

    def test_fresh_x_and_y_every_connection(self):
        a, b = self.run_both(), self.run_both()
        self.assertNotEqual(a["member"].X_hex, b["member"].X_hex)
        self.assertNotEqual(a["server"].Y_hex, b["server"].Y_hex)

    def test_erase(self):
        m = self.run_both()["member"]
        m.erase()
        self.assertIsNone(m.ephemeral_private)
        with self.assertRaises(HandshakeError):
            m.shared_secret()

    def test_member_cert_not_signed_by_founder(self):
        bad = self.cert("M1", self.m1_key, signer=generate_keypair())
        self.assertIsInstance(self.run_both(m_cert=bad)["server"], HandshakeError)

    def test_member_cert_from_another_group(self):
        bad = self.cert("M1", self.m1_key, group="11111111-22222222")
        self.assertIsInstance(self.run_both(m_cert=bad)["server"], HandshakeError)

    def test_server_cert_with_wrong_name(self):
        bad = self.cert("M2", self.server_key)  # valid founder cert, but not "server"
        self.assertIsInstance(self.run_both(s_cert=bad)["member"], HandshakeError)

    def test_server_signs_with_wrong_key(self):
        # Certificate is real, but the signature comes from another key (like Mallory).
        r = self.run_both(s_key=generate_keypair())
        self.assertIsInstance(r["member"], HandshakeError)

    def test_member_signs_with_wrong_key(self):
        r = self.run_both(m_key=generate_keypair())
        self.assertIsInstance(r["server"], HandshakeError)

    def test_weak_unsigned_handshake_runs(self):
        r = self.run_both(signed=False)
        self.assertEqual(r["member"].shared_secret(), r["server"].shared_secret())


if __name__ == "__main__":
    unittest.main()