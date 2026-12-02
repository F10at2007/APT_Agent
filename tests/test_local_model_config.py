from pathlib import Path
import sys
import tempfile
from unittest import TestCase

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from local_model_config import load_model_config


class ModelConfigTests(TestCase):
    def load(self, extra, environment):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / '.env'
            path.write_text('BASE_URL=https://example.test/v1\nMODEL_NAME=test\n' + extra, encoding='utf-8-sig')
            return load_model_config(path, environment)

    def test_environment_reference_is_expanded_instead_of_sent_literally(self):
        config = self.load('API_KEY=${DEEPSEEK_API_KEY}\n', {'DEEPSEEK_API_KEY': 'test-secret'})
        self.assertEqual(config['API_KEY'], 'test-secret')

    def test_quoted_value_comments_and_local_reference_are_supported(self):
        config = self.load('TOKEN=${REAL_TOKEN}\nexport API_KEY="${TOKEN}" # note\n', {'REAL_TOKEN': 'test#secret'})
        self.assertEqual(config['API_KEY'], 'test#secret')

    def test_missing_reference_and_cycle_fail_before_any_request(self):
        for text in ('API_KEY=${ABSENT}\n', 'TOKEN=${API_KEY}\nAPI_KEY=${TOKEN}\n'):
            with self.assertRaises(ValueError):
                self.load(text, {})

    def test_explicit_config_wins_over_unrelated_generic_environment_key(self):
        config = self.load('API_KEY=${REAL_TOKEN}\n', {'API_KEY': 'other-provider', 'REAL_TOKEN': 'right-provider'})
        self.assertEqual(config['API_KEY'], 'right-provider')
