import unittest

from detect import analyse, parse


def failed(second, user="root", ip="198.51.100.7"):
    return f"Jan 12 10:{second // 60:02}:{second % 60:02} srv sshd[1]: Failed password for {user} from {ip} port 4000 ssh2"


class DetectorTests(unittest.TestCase):
    def test_sample_log(self):
        with open("sample_auth.log", encoding="utf-8") as log:
            alerts = analyse(parse(log, 2026))
        self.assertEqual([(a["type"], a["ip"]) for a in alerts], [
            ("brute_force", "198.51.100.7"),
            ("login_after_failures", "198.51.100.7"),
            ("password_spraying", "203.0.113.9"),
        ])

    def test_slow_failures_do_not_alert(self):
        lines = [failed(i * 400) for i in range(8)]
        self.assertEqual(analyse(parse(lines, 2026)), [])

    def test_iso_timestamps(self):
        line = "2026-01-12T10:00:00.123456+01:00 srv sshd-session[7]: Failed password for root from 2001:db8::1 port 22 ssh2"
        event = next(parse([line]))
        self.assertEqual((event["ip"], event["ok"]), ("2001:db8::1", False))

    def test_hostile_username_cannot_spoof_the_address(self):
        line = failed(0, user="invalid user x from 192.0.2.99 port 1", ip="198.51.100.7")
        self.assertEqual(next(parse([line], 2026))["ip"], "198.51.100.7")


if __name__ == "__main__":
    unittest.main()
