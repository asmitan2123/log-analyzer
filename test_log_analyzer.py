import unittest

from log_analyzer import analyze, parse_log


def line(time, result="Failed", user="root", ip="203.0.113.1"):
    return f"Mar 10 {time} web01 sshd[1]: {result} password for {user} from {ip} port 22 ssh2"


def names(lines):
    return [f["name"] for f in analyze(parse_log(lines, 2026))]


class LogAnalyzerTests(unittest.TestCase):
    def test_five_failures_is_brute_force(self):
        self.assertEqual(names([line(f"10:0{i}:00") for i in range(5)]), ["Brute force"])

    def test_four_failures_is_fine(self):
        self.assertEqual(names([line(f"10:0{i}:00") for i in range(4)]), [])

    def test_slow_failures_are_outside_the_window(self):
        self.assertEqual(names([line(f"1{i}:00:00") for i in range(6)]), [])

    def test_many_usernames_is_spraying(self):
        lines = [line(f"10:0{i}:00", user=f"user{i}") for i in range(5)]
        self.assertEqual(names(lines), ["Password spraying"])

    def test_success_after_failures_is_possible_break_in(self):
        lines = [line(f"10:0{i}:00") for i in range(5)] + [line("10:06:00", "Accepted")]
        self.assertEqual(names(lines), ["Possible break-in", "Brute force"])

    def test_night_login(self):
        self.assertEqual(names([line("03:00:00", "Accepted")]), ["Login at unusual hour"])

    def test_repeated_message_is_counted(self):
        text = ("Mar 10 10:00:00 web01 sshd[1]: message repeated 5 times: "
                "[ Failed password for invalid user bob from 203.0.113.1 port 22 ssh2]")
        self.assertEqual(len(parse_log([text], 2026)), 5)

    def test_other_lines_are_ignored(self):
        self.assertEqual(parse_log(["Mar 10 10:00:00 web01 cron[1]: job started"], 2026), [])


if __name__ == "__main__":
    unittest.main()
