"""Practice completion and report recovery contracts beyond the legacy E2E suite."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from unittest.mock import MagicMock, patch

from daily_automations.core.config import AppConfig
from daily_automations.core.delivery import poll_daily_actions
from daily_automations.core.pipeline import read_snapshot
from daily_automations.core.storage import StateStore
from daily_automations.r2_mastery.kata_engine import select_daily_kata


def test_selection_is_pending_until_explicit_completion_and_retries_reuse_it(tmp_path):
    with StateStore(tmp_path / 'state.sqlite') as store:
        kata = select_daily_kata(store=store, no_network=True)
        row_id = store.ensure_daily_drill(kata)
        assert store.get_streak_stats()['total_drills'] == 0
        assert store.ensure_daily_drill(kata) == row_id
        assert len(store.list_drills()) == 1
        assert not store.mark_drill_completed('unknown')
        assert store.mark_drill_completed(str(row_id))
        assert not store.mark_drill_completed(str(row_id))
        assert store.get_streak_stats()['total_drills'] == 1
        again = select_daily_kata(store=store, no_network=True)
        assert again['id'] == kata['id'] and again['completed'] is True
        assert store.ensure_daily_drill(again) == row_id


def test_completed_yesterday_rotates_to_an_unseen_topic(tmp_path):
    with StateStore(tmp_path / 'state.sqlite') as store:
        first = select_daily_kata(store=store)
        yesterday = (datetime.now(timezone.utc).date() - timedelta(days=1)).isoformat()
        store.record_drill({**first, 'drill_date': yesterday, 'completed': True, 'status': 'completed'})
        assert select_daily_kata(store=store)['id'] != first['id']


def test_concurrent_daily_runs_share_one_pending_row(tmp_path):
    db = tmp_path / 'state.sqlite'
    with StateStore(db):
        pass

    def create(_):
        with StateStore(db) as store:
            return store.ensure_daily_drill(select_daily_kata())

    with ThreadPoolExecutor(max_workers=4) as executor:
        ids = list(executor.map(create, range(8)))
    assert len(set(ids)) == 1
    with StateStore(db) as store:
        assert len(store.list_drills()) == 1


def test_imap_completion_updates_the_planned_drill_once(tmp_path):
    cfg = AppConfig.from_workspace(tmp_path, load_dotenv=False)
    cfg.gmail_user, cfg.gmail_app_pass = 'owner@example.com', 'test-only'
    with StateStore(tmp_path / 'state.sqlite') as store:
        row_id = store.ensure_daily_drill(select_daily_kata())
        msg = EmailMessage()
        msg['From'] = cfg.gmail_user
        msg['Subject'] = f'[DAILY-ACTION] DRILL_DONE {row_id}'
        msg['Message-ID'] = '<completed-drill@example.com>'
        msg.set_content('Finished the practice and checked its result.')
        imap = MagicMock()
        imap.select.return_value = ('OK', [b'1'])
        imap.search.return_value = ('OK', [b'1'])
        imap.fetch.return_value = ('OK', [(b'1', msg.as_bytes())])
        with patch('imaplib.IMAP4_SSL', return_value=imap):
            assert len(poll_daily_actions(cfg, state_store=store)) == 1
            assert poll_daily_actions(cfg, state_store=store) == []
        assert store.get_streak_stats()['total_drills'] == 1
        assert store.list_drills()[0]['status'] == 'completed'


def test_corrupt_or_wrong_shape_snapshot_is_ignored(tmp_path):
    snapshot = tmp_path / 'previous.json'
    for content in ('{broken', '[]', 'null'):
        snapshot.write_text(content, encoding='utf-8')
        assert read_snapshot(snapshot) is None
