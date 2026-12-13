"""Offline defense regression checks. Run python -m scripts.verify_defense."""
import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import patch

import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.middleware import guard
from app.models.isolation import IsolationEntry
from app.services import alert_dispatcher as alerts
from app.services import isolation


class DefenseTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        engine = create_engine("sqlite://", poolclass=StaticPool,
                               connect_args={"check_same_thread": False})
        self.addCleanup(engine.dispose)
        IsolationEntry.__table__.create(engine)
        self.sessions = sessionmaker(engine, expire_on_commit=False)
        self.enterContext(patch.object(guard, "SessionLocal", self.sessions))
        self.enterContext(patch.object(guard.settings, "guard_mode_enabled", True))
        self.enterContext(patch.object(guard.settings, "auto_isolate_ip", False))

    def test_policy(self):
        with self.sessions() as db:
            def apply(ip, sid, reason="risk_isolate"):
                isolation.isolate_risky_session(db, session_id=sid, source_ip=ip, reason=reason)

            apply("8.8.8.8", "one")
            self.assertEqual(db.query(IsolationEntry).count(), 1)
            with patch.object(guard.settings, "auto_isolate_ip", True):
                apply("127.0.0.1", "two")
                apply("192.168.1.1", "three")
                apply("unknown", "four")
                apply("8.8.8.8", "five", "canary_token_echo")
                self.assertEqual(db.query(IsolationEntry).filter_by(kind="ip").count(), 0)
                apply("8.8.8.8", "six")
            entry = isolation.get_active_isolation(db, source_ip="8.8.8.8", session_id="")
            self.assertTrue(isolation.revoke_isolation(db, entry.id))
            row = db.query(IsolationEntry).filter_by(value="one").one()
            row.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)
            db.commit()
            self.assertIsNone(isolation.get_active_isolation(db, source_ip="8.8.8.8", session_id="one"))

    async def test_guard(self):
        for name, value in {
            "_is_platform_path": False, "_cached_upstreams": {"local.test": "http://stub.invalid"},
            "count_recent_events": 0, "count_recent_events_by_ip": 0, "count_recent_decisions": 0,
            "identify_from_headers": None,
        }.items():
            self.enterContext(patch.object(guard, name, return_value=value))
        white = self.enterContext(patch.object(guard, "is_ip_whitelisted", return_value=False))
        audit = self.enterContext(patch.object(guard, "create_event"))
        notify = self.enterContext(patch.object(guard, "notify_defense"))
        classify = self.enterContext(patch.object(guard, "classify_http_request"))
        app = guard.GuardProxyMiddleware(None)
        for verdict, code in [("isolate", 503), ("block", 403)]:
            classify.return_value = SimpleNamespace(decision=verdict, signals=[], score=95)
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),
                                         base_url="http://local.test") as client:
                response = await client.get("/")
                self.assertEqual(response.status_code, code)
                self.assertEqual(audit.call_args.kwargs["status_code"], code)
                self.assertEqual(notify.call_args.args[0], "guard_" + verdict)
                self.assertEqual((await client.get("/")).status_code, 503)
        self.assertEqual(notify.call_count, 2)
        white.return_value = True
        # Stop at the proxy boundary before any upstream I/O.
        with patch.object(guard, "_limit_bytes", side_effect=RuntimeError("allowed")):
            req = guard.Request({"type": "http", "method": "GET", "path": "/",
                                 "query_string": b"", "headers": [(b"host", b"local.test")]})
            with self.assertRaisesRegex(RuntimeError, "allowed"):
                await app.dispatch(req, None)
        self.assertEqual(notify.call_count, 2)

    def test_alert(self):
        dispatcher = alerts.AlertDispatcher()
        with patch.object(alerts, "get_alert_dispatcher", return_value=dispatcher), \
                patch.object(dispatcher, "start_event") as enqueue:
            alerts.notify_defense("guard_block", "192.0.2.1", "block", 95)
        payload = enqueue.call_args.args[0]
        self.assertEqual(payload.path, "")
        with patch.object(dispatcher, "_load_policy_and_channels", return_value=([], {})), \
                patch.object(alerts.logger, "warning") as log:
            dispatcher.dispatch_sync(payload)
            dispatcher.dispatch_sync(payload)
            log.assert_called_once()
        policy = SimpleNamespace(is_active=True, event_scope="threat", min_risk_score=70,
                                 delivery_channels_json=["test"])
        channel = SimpleNamespace(id=1, name="test", is_active=True, channel_type="webhook")
        with patch.object(dispatcher, "_load_policy_and_channels", return_value=([policy], {"test": channel})), \
                patch.object(dispatcher, "_send_to_channel", return_value=False) as send, \
                patch.object(guard.settings, "alerts_enabled", True):
            self.assertFalse(dispatcher.dispatch_sync(payload)["ok"])
            dispatcher.dispatch_sync(payload)
            send.assert_called_once()


if __name__ == "__main__":
    unittest.main()
