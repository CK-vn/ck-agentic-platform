import unittest

from onboarding import create_onboarding


class OnboardingTest(unittest.TestCase):
    def test_accepts_a_valid_request(self):
        request = {"name": "Ada Example", "email": "ada@example.com"}
        self.assertEqual(create_onboarding(request), (201, request))


if __name__ == "__main__":
    unittest.main()
