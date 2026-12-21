import unittest

from crawler.robots import RobotsPolicy, RobotsPolicyChecker
from crawler.security import HttpResponseData


class TestRobotsCompliance(unittest.TestCase):
    def test_robots_allow_disallow_and_specificity(self) -> None:
        robots_txt = """
User-agent: VERIQ-Crawler
Allow: /research/public-report
Disallow: /research/
Crawl-delay: 2.5

User-agent: *
Disallow: /private/
Request-rate: 1/4s
"""
        policy = RobotsPolicy.parse(robots_txt)
        self.assertTrue(policy.can_fetch('VERIQ-Crawler/1.0', 'https://example.org/research/public-report'))
        self.assertFalse(policy.can_fetch('VERIQ-Crawler/1.0', 'https://example.org/research/draft-secret'))
        self.assertEqual(policy.crawl_delay('VERIQ-Crawler/1.0'), 2.5)
        self.assertEqual(policy.crawl_delay('OtherBot/1.0'), 4.0)
        self.assertFalse(policy.can_fetch('OtherBot/1.0', 'https://example.org/private/data'))

    def test_robots_404_allows_while_5xx_429_403_and_timeout_fail_closed(self) -> None:
        def make_checker(behavior):
            def fetcher(url: str, timeout: int) -> HttpResponseData:
                if isinstance(behavior, Exception):
                    raise behavior
                return HttpResponseData(status=behavior, final_url=url, headers={}, body=b'')
            return RobotsPolicyChecker(fetcher=fetcher)

        # RFC 9309: 404 / 410 -> absent robots.txt -> allowed
        allowed_404, _ = make_checker(404).can_fetch('https://example.org/article')
        self.assertTrue(allowed_404)

        allowed_410, _ = make_checker(410).can_fetch('https://example.org/article')
        self.assertTrue(allowed_410)

        # Security/compliance: 500, 503, 429, 403, 401 -> fail closed
        for code in (500, 503, 429, 403, 401):
            checker = make_checker(code)
            allowed, _ = checker.can_fetch('https://example.org/article')
            self.assertFalse(allowed, f'Expected HTTP {code} robots.txt to fail closed')
            log = checker.get_compliance_log()
            self.assertEqual(len(log), 1)
            self.assertEqual(log[0]['allowed'], False)

        # Network / timeout exception -> fail closed
        timeout_checker = make_checker(TimeoutError('timed out'))
        allowed_err, _ = timeout_checker.can_fetch('https://example.org/article')
        self.assertFalse(allowed_err)

        # SSRF ValueError -> fail closed
        ssrf_checker = make_checker(ValueError('SSRF_BLOCKED:private_ip'))
        allowed_ssrf, _ = ssrf_checker.can_fetch('https://example.org/article')
        self.assertFalse(allowed_ssrf)

    def test_robots_ttl_cache_expires_and_refreshes_without_secret_leaks(self) -> None:
        clock_now = [100.0]
        calls = [0]

        def fetcher(url: str, timeout: int) -> HttpResponseData:
            calls[0] += 1
            if calls[0] == 1:
                return HttpResponseData(status=503, final_url=url, headers={}, body=b'')
            return HttpResponseData(
                status=200,
                final_url=url,
                headers={},
                body=b'User-agent: *\nAllow: /reports/\nDisallow: /admin/\n',
            )

        checker = RobotsPolicyChecker(
            fetcher=fetcher,
            cache_ttl_sec=60.0,
            fail_closed_ttl_sec=10.0,
            clock_fn=lambda: clock_now[0],
        )

        # First call sees 503 -> fail-closed cached for 10s
        ok1, _ = checker.can_fetch('https://user:secretpass@example.org/reports/annual?token=abc')
        self.assertFalse(ok1)
        self.assertEqual(calls[0], 1)

        # Within fail-closed TTL -> cached
        clock_now[0] = 105.0
        ok2, _ = checker.can_fetch('https://example.org/reports/annual')
        self.assertFalse(ok2)
        self.assertEqual(calls[0], 1)

        # After fail-closed TTL expires -> re-fetches and allows /reports/, disallows /admin/
        clock_now[0] = 112.0
        ok3, _ = checker.can_fetch('https://example.org/reports/annual')
        self.assertTrue(ok3)
        self.assertEqual(calls[0], 2)

        ok_admin, _ = checker.can_fetch('https://example.org/admin/panel')
        self.assertFalse(ok_admin)

        # Compliance log must never expose query token secrets
        log_entries = checker.get_compliance_log()
        for entry in log_entries:
            self.assertNotIn('secretpass', str(entry))
            self.assertNotIn('token=abc', str(entry))


if __name__ == '__main__':
    unittest.main()
