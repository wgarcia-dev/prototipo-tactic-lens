"""Exercise the delivery ledger with a disposable SQLite queue and mocked HTTP."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from collector import sqlite_sender


class CollectorRetry(unittest.TestCase):
    def test_preserves_source_after_lost_receipt_and_accepts_verified_duplicate(self):
        with TemporaryDirectory() as folder:
            path = Path(folder, "test.sqlite")
            payload = json.dumps({"eventid":"cowrie.session.connect", "session":"fixture", "src_ip":"192.0.2.9"})
            with closing(sqlite3.connect(path)) as initial, initial:
                initial.execute("CREATE TABLE queue (id INTEGER PRIMARY KEY, payload TEXT, sent INTEGER DEFAULT 0)")
                initial.execute("INSERT INTO queue (payload) VALUES (?)", (payload,))
                digest = sqlite_sender.schema_hash(initial, "queue")
            mapping = {"table":"queue", "id_column":"id", "json_column":"payload", "sent_column":"sent",
                       "sent_value":1, "schema_sha256":digest}
            self.assertTrue(sqlite_sender.prepare_queue(path, mapping, Path(folder) / "backup").is_file())
            destination = ("http://127.0.0.1:18765/api/ingesta/eventos", "synthetic-key")
            with closing(sqlite_sender.connect(path)) as db, \
                 patch.object(sqlite_sender, "post", side_effect=TimeoutError()) as send:
                self.assertEqual(sqlite_sender.deliver_pending(db, mapping, *destination), 0)
                source = send.call_args.args[2][0]["_collector"]["source_id"]
                self.assertEqual(sqlite_sender.status(db, mapping)["pendientes"], 1)
                self.assertEqual(db.execute("SELECT payload, sent FROM queue").fetchone(), (payload, 0))

            with closing(sqlite_sender.connect(path)) as reopened:
                result = {"contrato":sqlite_sender.CONTRACT, "recibidos":1, "insertados":0, "duplicados":1,
                          "rechazados":0, "confirmaciones":[{"indice":0, "source_id":source,
                                                             "estado":"duplicado", "id_evento":7}]}
                with patch.object(sqlite_sender.time, "time", return_value=4_000_000_000), \
                     patch.object(sqlite_sender, "post", return_value=result) as send:
                    self.assertEqual(sqlite_sender.deliver_pending(reopened, mapping, *destination), 1)
                    self.assertEqual(send.call_args.args[2][0]["_collector"]["source_id"], source)
                self.assertEqual(reopened.execute("SELECT payload, sent FROM queue").fetchone(), (payload, 1))
                self.assertEqual(sqlite_sender.status(reopened, mapping)["pendientes"], 0)
