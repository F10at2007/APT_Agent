from unittest import TestCase

from submission_agent.gateway import BudgetPool, parse_models
from submission_agent.investigation import InvestigationBudget


class InvestigationBudgetTests(TestCase):
    def test_task_caps_charge_shared_pool_and_reallocate_unused_funds(self):
        now = [0]
        pool = BudgetPool(cap=20, seconds=2100, clock=lambda: now[0])
        scene = pool.allocate(21)
        first = InvestigationBudget(scene, 4)
        self.assertAlmostEqual(first.cap, 20 / 21 / 4)
        self.assertFalse(first.admits(first.cap + .001))
        model = parse_models('hy4-flash')[0]
        first.charge(model, 1000, 100, True)
        self.assertEqual(first.spent, scene.spent)
        self.assertEqual(scene.spent, pool.spent)
        now[0] = first.deadline + .1
        with self.assertRaises(TimeoutError):
            first.check()
        scene.check()
        next_task = InvestigationBudget(scene, 3)
        self.assertGreater(next_task.cap, first.cap)
        self.assertGreater(next_task.remaining_time(True), 0)

    def test_twenty_one_unlabeled_scenarios_write_complete_contract(self):
        from contextlib import redirect_stderr
        import io
        import json
        import os
        from pathlib import Path
        import tempfile
        from unittest.mock import patch
        from submission_agent.prediction import validate_prediction
        from submission_agent.runner import main
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for i in range(21):
                scene = root / 'data' / f'scene-{i:02}'
                path = scene / 'data' / 'host' / 'ecar.json'
                path.parent.mkdir(parents=True)
                path.write_text(json.dumps(dict(hostname='host', timestamp_ms=1700000000000,
                    object='PROCESS', action='CREATE', pid=10,
                    properties=dict(image_path='/usr/bin/normal-service'))) + '\n', encoding='utf-8')
                (scene / 'Label_Index.json').write_text(json.dumps({'pr-one':
                    dict(filepath='data/host/ecar.json', linenumber=1)}), encoding='utf-8')
            with patch.dict(os.environ, dict(DATA_PATH=str(root / 'data'), ANSWER_PATH=str(root / 'answers'),
                    AGENT_TRACK='B', OPENAI_MODEL='[]', OPENAI_BASE_URL='', OPENAI_API_KEY='',
                    AGENT_TIME_SECONDS='120', AGENT_BUDGET_CNY='20')), redirect_stderr(io.StringIO()):
                self.assertEqual(main(), 0)
            self.assertEqual(len(list((root / 'answers').glob('*/predict.json'))), 21)
            self.assertTrue((root / 'answers' / 'done.txt').is_file())
            for path in (root / 'answers').glob('*/predict.json'):
                result = json.loads(path.read_text(encoding='utf-8'))
                validate_prediction(result, {'pr-one'})
                self.assertEqual(result['physical_id_set'], [])
