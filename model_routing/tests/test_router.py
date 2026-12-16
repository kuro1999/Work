import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from router import route

class RoutingTests(unittest.TestCase):
    def test_free_for_public_format(self):
        self.assertEqual(route('format','public')['tier'], 'free')
    def test_free_disabled(self):
        self.assertEqual(route('format','public',free_available=False)['tier'], 'light')
    def test_approved_project_not_free(self):
        self.assertEqual(route('extract','project_approved')['tier'], 'light')
    def test_restricted_stops(self):
        self.assertEqual(route('format','restricted')['action'], 'stop')
    def test_architecture_direct(self):
        self.assertEqual(route('architecture','synthetic')['tier'], 'standard')
    def test_complex_review(self):
        self.assertEqual(route('complex_review','synthetic')['tier'], 'advanced')
    def test_pass_stops(self):
        self.assertEqual(route('format','public','passed')['action'], 'finish')
    def test_escalation_is_manual(self):
        r = route('format','public','quality_failed','free')
        self.assertEqual((r['action'],r['tier'],r['automatic_execution']), ('approval_required','light',False))
    def test_stop_reasons(self):
        for reason in ('denied','missing_input','safety_stop','quota_limit'):
            self.assertEqual(route('format','public',reason,'free')['action'], 'stop')
    def test_budget(self):
        self.assertEqual(route('format','public','quality_failed','light',2)['action'], 'stop')
    def test_top_tier(self):
        self.assertEqual(route('complex_review','public','quality_failed','advanced')['action'], 'stop')
    def test_unknown_task(self):
        self.assertEqual(route('unknown','public')['action'], 'stop')
    def test_missing_current(self):
        self.assertEqual(route('format','public','quality_failed')['action'], 'stop')

if __name__ == '__main__':
    unittest.main()
